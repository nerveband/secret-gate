package opsdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	onepassword "github.com/1password/onepassword-sdk-go"

	"github.com/nerveband/secret-gate/internal/opconnect"
)

const (
	maxRequestBodyBytes = 2 << 20 // 2 MiB safety cap on inbound JSON bodies
	vaultCacheTTL       = 30 * time.Second
)

// sdkBackend is the narrow subset of onepassword.Client methods used by the
// Connect-compatible HTTP transport, extracted so unit tests can mock it
// without touching 1Password.com.
type sdkBackend interface {
	ListVaults(ctx context.Context) ([]onepassword.VaultOverview, error)
	ListItems(ctx context.Context, vaultID string) ([]onepassword.ItemOverview, error)
	GetItem(ctx context.Context, vaultID, itemID string) (onepassword.Item, error)
	CreateItem(ctx context.Context, params onepassword.ItemCreateParams) (onepassword.Item, error)
	PutItem(ctx context.Context, item onepassword.Item) (onepassword.Item, error)
	ReadFile(ctx context.Context, vaultID, itemID string, attr onepassword.FileAttributes) ([]byte, error)
}

type liveSDKBackend struct {
	token   string
	version string

	mu     sync.Mutex
	client *onepassword.Client
}

func (b *liveSDKBackend) sdk(ctx context.Context) (*onepassword.Client, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client != nil {
		return b.client, nil
	}
	c, err := onepassword.NewClient(ctx,
		onepassword.WithServiceAccountToken(b.token),
		onepassword.WithIntegrationInfo("Secret Gate", b.version),
	)
	if err != nil {
		return nil, fmt.Errorf("connect to 1Password SDK: %w", err)
	}
	b.client = c
	return c, nil
}

func (b *liveSDKBackend) ListVaults(ctx context.Context) ([]onepassword.VaultOverview, error) {
	c, err := b.sdk(ctx)
	if err != nil {
		return nil, err
	}
	return c.Vaults().List(ctx)
}

func (b *liveSDKBackend) ListItems(ctx context.Context, vaultID string) ([]onepassword.ItemOverview, error) {
	c, err := b.sdk(ctx)
	if err != nil {
		return nil, err
	}
	return c.Items().List(ctx, vaultID)
}

func (b *liveSDKBackend) GetItem(ctx context.Context, vaultID, itemID string) (onepassword.Item, error) {
	c, err := b.sdk(ctx)
	if err != nil {
		return onepassword.Item{}, err
	}
	return c.Items().Get(ctx, vaultID, itemID)
}

func (b *liveSDKBackend) CreateItem(ctx context.Context, params onepassword.ItemCreateParams) (onepassword.Item, error) {
	c, err := b.sdk(ctx)
	if err != nil {
		return onepassword.Item{}, err
	}
	return c.Items().Create(ctx, params)
}

func (b *liveSDKBackend) PutItem(ctx context.Context, item onepassword.Item) (onepassword.Item, error) {
	c, err := b.sdk(ctx)
	if err != nil {
		return onepassword.Item{}, err
	}
	return c.Items().Put(ctx, item)
}

func (b *liveSDKBackend) ReadFile(ctx context.Context, vaultID, itemID string, attr onepassword.FileAttributes) ([]byte, error) {
	c, err := b.sdk(ctx)
	if err != nil {
		return nil, err
	}
	return c.Items().Files().Read(ctx, vaultID, itemID, attr)
}

// Transport implements http.RoundTripper by translating 1Password Connect REST
// requests made by opconnect.Client into 1Password Go SDK calls using a
// Service Account token.
type Transport struct {
	backend sdkBackend

	vaultMu     sync.Mutex
	vaultCache  []onepassword.VaultOverview
	vaultCached time.Time
}

// NewTransport creates a Connect-compatible RoundTripper backed by a 1Password
// Service Account token.
func NewTransport(token, version string) *Transport {
	return &Transport{
		backend: &liveSDKBackend{token: token, version: version},
	}
}

// NewTransportWithBackend builds a Transport around a custom sdkBackend (used
// by tests).
func NewTransportWithBackend(backend sdkBackend) *Transport {
	return &Transport{backend: backend}
}

func (t *Transport) listVaultsCached(ctx context.Context) ([]onepassword.VaultOverview, error) {
	t.vaultMu.Lock()
	if len(t.vaultCache) > 0 && time.Since(t.vaultCached) < vaultCacheTTL {
		out := append([]onepassword.VaultOverview(nil), t.vaultCache...)
		t.vaultMu.Unlock()
		return out, nil
	}
	t.vaultMu.Unlock()

	vaults, err := t.backend.ListVaults(ctx)
	if err != nil {
		return nil, err
	}
	t.vaultMu.Lock()
	t.vaultCache = append([]onepassword.VaultOverview(nil), vaults...)
	t.vaultCached = time.Now()
	t.vaultMu.Unlock()
	return vaults, nil
}

// RoundTrip serves the subset of 1Password Connect v1 endpoints used by
// opconnect.Client.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	p := req.URL.Path

	if req.Method == http.MethodGet && p == "/health" {
		if _, err := t.backend.ListVaults(ctx); err != nil {
			return jsonResponse(req, http.StatusServiceUnavailable, map[string]string{"message": "1Password SDK unreachable"}), nil
		}
		return jsonResponse(req, http.StatusOK, map[string]string{"status": "ok"}), nil
	}

	if req.Method == http.MethodGet && p == "/v1/vaults" {
		vaults, err := t.listVaultsCached(ctx)
		if err != nil {
			return sdkErrorResponse(req, err), nil
		}
		out := make([]opconnect.Vault, 0, len(vaults))
		for _, v := range vaults {
			out = append(out, opconnect.Vault{ID: v.ID, Name: v.Title})
		}
		return jsonResponse(req, http.StatusOK, out), nil
	}

	if !strings.HasPrefix(p, "/v1/vaults/") {
		return jsonResponse(req, http.StatusNotFound, map[string]string{"message": "not found"}), nil
	}
	rest := strings.TrimPrefix(p, "/v1/vaults/")
	parts := strings.Split(rest, "/")
	if len(parts) < 2 || parts[1] != "items" {
		return jsonResponse(req, http.StatusNotFound, map[string]string{"message": "not found"}), nil
	}
	vaultID, err := url.PathUnescape(parts[0])
	if err != nil {
		return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "invalid vault id"}), nil
	}

	// GET /v1/vaults/{vaultID}/items
	if len(parts) == 2 && req.Method == http.MethodGet {
		hasFilter := req.URL.Query().Has("filter")
		var titleFilter string
		if hasFilter {
			var ok bool
			titleFilter, ok = parseExactTitleFilter(req.URL.Query().Get("filter"))
			if !ok {
				return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "invalid filter expression"}), nil
			}
		}
		overviews, err := t.backend.ListItems(ctx, vaultID)
		if err != nil {
			return sdkErrorResponse(req, err), nil
		}
		out := make([]opconnect.Item, 0, len(overviews))
		for _, ov := range overviews {
			if ov.State == onepassword.ItemStateArchived {
				continue
			}
			if hasFilter && ov.Title != titleFilter {
				continue
			}
			out = append(out, opconnect.Item{
				ID:       ov.ID,
				Title:    ov.Title,
				Vault:    opconnect.Vault{ID: ov.VaultID},
				Category: sdkCategoryToConnect(ov.Category),
				Tags:     ov.Tags,
			})
		}
		return jsonResponse(req, http.StatusOK, out), nil
	}

	// POST /v1/vaults/{vaultID}/items
	if len(parts) == 2 && req.Method == http.MethodPost {
		var in opconnect.Item
		if req.Body != nil {
			defer req.Body.Close()
			body, err := io.ReadAll(io.LimitReader(req.Body, maxRequestBodyBytes+1))
			if err != nil {
				return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "could not read request body"}), nil
			}
			if int64(len(body)) > maxRequestBodyBytes {
				return jsonResponse(req, http.StatusRequestEntityTooLarge, map[string]string{"message": "request body too large"}), nil
			}
			if len(bytes.TrimSpace(body)) > 0 {
				if err := json.Unmarshal(body, &in); err != nil {
					return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "invalid JSON body"}), nil
				}
			}
		}
		// Connect's CheckWriteCapability sends an empty `{}` body and interprets
		// HTTP 400 as verified write authorization. Because the 1Password Service
		// Account SDK does not expose a non-mutating write-permission probe, fail
		// closed with HTTP 503 rather than falsely reporting read-only tokens as
		// writable.
		if strings.TrimSpace(in.Title) == "" && len(in.Fields) == 0 {
			return jsonResponse(req, http.StatusServiceUnavailable, map[string]string{
				"message": "write capability cannot be pre-verified in Service Account SDK mode without mutating data",
			}), nil
		}
		params := connectItemToCreateParams(vaultID, &in)
		created, err := t.backend.CreateItem(ctx, params)
		if err != nil {
			return sdkErrorResponse(req, err), nil
		}
		return jsonResponse(req, http.StatusOK, sdkItemToConnect(created)), nil
	}

	// GET /v1/vaults/{vaultID}/items/{itemID}
	if len(parts) == 3 && req.Method == http.MethodGet {
		itemID, err := url.PathUnescape(parts[2])
		if err != nil {
			return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "invalid item id"}), nil
		}
		item, err := t.backend.GetItem(ctx, vaultID, itemID)
		if err != nil {
			return sdkErrorResponse(req, err), nil
		}
		return jsonResponse(req, http.StatusOK, sdkItemToConnect(item)), nil
	}

	// PUT /v1/vaults/{vaultID}/items/{itemID}
	if len(parts) == 3 && req.Method == http.MethodPut {
		itemID, err := url.PathUnescape(parts[2])
		if err != nil {
			return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "invalid item id"}), nil
		}
		var in opconnect.Item
		if req.Body != nil {
			defer req.Body.Close()
			body, err := io.ReadAll(io.LimitReader(req.Body, maxRequestBodyBytes+1))
			if err != nil {
				return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "could not read request body"}), nil
			}
			if int64(len(body)) > maxRequestBodyBytes {
				return jsonResponse(req, http.StatusRequestEntityTooLarge, map[string]string{"message": "request body too large"}), nil
			}
			if err := json.Unmarshal(body, &in); err != nil {
				return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "invalid JSON body"}), nil
			}
		}
		existing, err := t.backend.GetItem(ctx, vaultID, itemID)
		if err != nil {
			return sdkErrorResponse(req, err), nil
		}
		// Enforce optimistic concurrency when the caller supplied a version.
		if in.Version != 0 && int(existing.Version) != in.Version {
			return jsonResponse(req, http.StatusConflict, map[string]string{"message": "item version conflict; reload and retry"}), nil
		}
		merged := mergeConnectItemIntoSDK(existing, &in)
		saved, err := t.backend.PutItem(ctx, merged)
		if err != nil {
			return sdkErrorResponse(req, err), nil
		}
		return jsonResponse(req, http.StatusOK, sdkItemToConnect(saved)), nil
	}

	// GET /v1/vaults/{vaultID}/items/{itemID}/files/{fileID}/content
	if len(parts) == 6 && parts[3] == "files" && parts[5] == "content" && req.Method == http.MethodGet {
		itemID, err := url.PathUnescape(parts[2])
		if err != nil {
			return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "invalid item id"}), nil
		}
		fileID, err := url.PathUnescape(parts[4])
		if err != nil {
			return jsonResponse(req, http.StatusBadRequest, map[string]string{"message": "invalid file id"}), nil
		}
		item, err := t.backend.GetItem(ctx, vaultID, itemID)
		if err != nil {
			return sdkErrorResponse(req, err), nil
		}
		// Match strictly by file ID so an attachment whose filename collides
		// with another attachment's ID can never be downloaded instead.
		var attr *onepassword.FileAttributes
		for _, f := range item.Files {
			if f.Attributes.ID == fileID {
				a := f.Attributes
				attr = &a
				break
			}
		}
		if attr == nil && item.Document != nil && item.Document.ID == fileID {
			a := *item.Document
			attr = &a
		}
		if attr == nil {
			return jsonResponse(req, http.StatusNotFound, map[string]string{"message": "file not found"}), nil
		}
		data, err := t.backend.ReadFile(ctx, vaultID, itemID, *attr)
		if err != nil {
			return sdkErrorResponse(req, err), nil
		}
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
			Body:          io.NopCloser(bytes.NewReader(data)),
			ContentLength: int64(len(data)),
			Request:       req,
		}, nil
	}

	return jsonResponse(req, http.StatusNotFound, map[string]string{"message": "not found"}), nil
}

func jsonResponse(req *http.Request, status int, payload any) *http.Response {
	b, _ := json.Marshal(payload)
	return &http.Response{
		StatusCode:    status,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(b)),
		ContentLength: int64(len(b)),
		Request:       req,
	}
}

func sdkErrorResponse(req *http.Request, err error) *http.Response {
	lower := strings.ToLower(err.Error())
	status := http.StatusBadGateway
	publicMsg := "1Password SDK request failed"
	switch {
	case strings.Contains(lower, "rate limit") || strings.Contains(lower, "too many requests") || strings.Contains(lower, "429"):
		status = http.StatusTooManyRequests
		publicMsg = "1Password Service Account rate limit exceeded"
	case strings.Contains(lower, "unauthorized") || strings.Contains(lower, "invalid token") || strings.Contains(lower, "authentication"):
		status = http.StatusUnauthorized
		publicMsg = "1Password Service Account authentication failed"
	case strings.Contains(lower, "forbidden") || strings.Contains(lower, "permission") || strings.Contains(lower, "access denied"):
		status = http.StatusForbidden
		publicMsg = "1Password Service Account lacks permission for this operation"
	case strings.Contains(lower, "not found") || strings.Contains(lower, "doesn't exist") || strings.Contains(lower, "does not exist"):
		status = http.StatusNotFound
		publicMsg = "requested 1Password resource was not found"
	case strings.Contains(lower, "conflict") || strings.Contains(lower, "version mismatch"):
		status = http.StatusConflict
		publicMsg = "1Password item version conflict"
	}
	return jsonResponse(req, status, map[string]string{"message": publicMsg})
}

func parseExactTitleFilter(filter string) (string, bool) {
	filter = strings.TrimSpace(filter)
	const prefix = `title eq "`
	if !strings.HasPrefix(filter, prefix) || !strings.HasSuffix(filter, `"`) || len(filter) < len(prefix)+1 {
		return "", false
	}
	return filter[len(prefix) : len(filter)-1], true
}

func sdkCategoryToConnect(cat onepassword.ItemCategory) string {
	switch cat {
	case onepassword.ItemCategoryLogin:
		return "LOGIN"
	case onepassword.ItemCategorySecureNote:
		return "SECURE_NOTE"
	case onepassword.ItemCategoryCreditCard:
		return "CREDIT_CARD"
	case onepassword.ItemCategoryCryptoWallet:
		return "CRYPTO_WALLET"
	case onepassword.ItemCategoryIdentity:
		return "IDENTITY"
	case onepassword.ItemCategoryPassword:
		return "PASSWORD"
	case onepassword.ItemCategoryDocument:
		return "DOCUMENT"
	case onepassword.ItemCategoryAPICredentials:
		return "API_CREDENTIAL"
	case onepassword.ItemCategoryBankAccount:
		return "BANK_ACCOUNT"
	case onepassword.ItemCategoryDatabase:
		return "DATABASE"
	case onepassword.ItemCategoryDriverLicense:
		return "DRIVER_LICENSE"
	case onepassword.ItemCategoryEmail:
		return "EMAIL_ACCOUNT"
	case onepassword.ItemCategoryMedicalRecord:
		return "MEDICAL_RECORD"
	case onepassword.ItemCategoryMembership:
		return "MEMBERSHIP"
	case onepassword.ItemCategoryOutdoorLicense:
		return "OUTDOOR_LICENSE"
	case onepassword.ItemCategoryPassport:
		return "PASSPORT"
	case onepassword.ItemCategoryRewards:
		return "REWARD_PROGRAM"
	case onepassword.ItemCategoryRouter:
		return "WIRELESS_ROUTER"
	case onepassword.ItemCategoryServer:
		return "SERVER"
	case onepassword.ItemCategorySSHKey:
		return "SSH_KEY"
	case onepassword.ItemCategorySocialSecurityNumber:
		return "SOCIAL_SECURITY_NUMBER"
	case onepassword.ItemCategorySoftwareLicense:
		return "SOFTWARE_LICENSE"
	default:
		return strings.ToUpper(string(cat))
	}
}

func connectCategoryToSDK(cat string) onepassword.ItemCategory {
	switch strings.ToUpper(strings.TrimSpace(cat)) {
	case "", "LOGIN":
		return onepassword.ItemCategoryLogin
	case "SECURE_NOTE":
		return onepassword.ItemCategorySecureNote
	case "CREDIT_CARD":
		return onepassword.ItemCategoryCreditCard
	case "CRYPTO_WALLET":
		return onepassword.ItemCategoryCryptoWallet
	case "IDENTITY":
		return onepassword.ItemCategoryIdentity
	case "PASSWORD":
		return onepassword.ItemCategoryPassword
	case "DOCUMENT":
		return onepassword.ItemCategoryDocument
	case "API_CREDENTIAL":
		return onepassword.ItemCategoryAPICredentials
	case "BANK_ACCOUNT":
		return onepassword.ItemCategoryBankAccount
	case "DATABASE":
		return onepassword.ItemCategoryDatabase
	case "DRIVER_LICENSE":
		return onepassword.ItemCategoryDriverLicense
	case "EMAIL_ACCOUNT":
		return onepassword.ItemCategoryEmail
	case "MEDICAL_RECORD":
		return onepassword.ItemCategoryMedicalRecord
	case "MEMBERSHIP":
		return onepassword.ItemCategoryMembership
	case "OUTDOOR_LICENSE":
		return onepassword.ItemCategoryOutdoorLicense
	case "PASSPORT":
		return onepassword.ItemCategoryPassport
	case "REWARD_PROGRAM":
		return onepassword.ItemCategoryRewards
	case "WIRELESS_ROUTER":
		return onepassword.ItemCategoryRouter
	case "SERVER":
		return onepassword.ItemCategoryServer
	case "SSH_KEY":
		return onepassword.ItemCategorySSHKey
	case "SOCIAL_SECURITY_NUMBER":
		return onepassword.ItemCategorySocialSecurityNumber
	case "SOFTWARE_LICENSE":
		return onepassword.ItemCategorySoftwareLicense
	default:
		return onepassword.ItemCategoryLogin
	}
}

func sdkFieldTypeToConnect(ft onepassword.ItemFieldType) string {
	switch ft {
	case onepassword.ItemFieldTypeConcealed:
		return "CONCEALED"
	case onepassword.ItemFieldTypeTOTP:
		return "OTP"
	case onepassword.ItemFieldTypeURL:
		return "URL"
	case onepassword.ItemFieldTypeEmail:
		return "EMAIL"
	case onepassword.ItemFieldTypeCreditCardNumber:
		return "CREDIT_CARD_NUMBER"
	case onepassword.ItemFieldTypeCreditCardType:
		return "CREDIT_CARD_TYPE"
	case onepassword.ItemFieldTypeMonthYear:
		return "MONTH_YEAR"
	case onepassword.ItemFieldTypeDate:
		return "DATE"
	case onepassword.ItemFieldTypePhone:
		return "PHONE"
	case onepassword.ItemFieldTypeMenu:
		return "MENU"
	case onepassword.ItemFieldTypeReference:
		return "REFERENCE"
	case onepassword.ItemFieldTypeSSHKey:
		return "SSHKEY"
	case onepassword.ItemFieldTypeAddress:
		return "ADDRESS"
	default:
		return "STRING"
	}
}

func connectFieldTypeToSDK(t string) onepassword.ItemFieldType {
	switch strings.ToUpper(strings.TrimSpace(t)) {
	case "CONCEALED":
		return onepassword.ItemFieldTypeConcealed
	case "OTP":
		return onepassword.ItemFieldTypeTOTP
	case "URL":
		return onepassword.ItemFieldTypeURL
	case "EMAIL":
		return onepassword.ItemFieldTypeEmail
	case "CREDIT_CARD_NUMBER":
		return onepassword.ItemFieldTypeCreditCardNumber
	case "CREDIT_CARD_TYPE":
		return onepassword.ItemFieldTypeCreditCardType
	case "MONTH_YEAR":
		return onepassword.ItemFieldTypeMonthYear
	case "DATE":
		return onepassword.ItemFieldTypeDate
	case "PHONE":
		return onepassword.ItemFieldTypePhone
	case "MENU":
		return onepassword.ItemFieldTypeMenu
	case "REFERENCE":
		return onepassword.ItemFieldTypeReference
	case "SSHKEY":
		return onepassword.ItemFieldTypeSSHKey
	case "ADDRESS":
		return onepassword.ItemFieldTypeAddress
	default:
		return onepassword.ItemFieldTypeText
	}
}

// connectValueToSDK converts Connect's normalized MONTH_YEAR (YYYYMM) and DATE
// (unix seconds) representations into the formats expected by the 1Password SDK
// (MM/YYYY and YYYY-MM-DD UTC).
func connectValueToSDK(ft onepassword.ItemFieldType, v string) string {
	s := strings.TrimSpace(v)
	switch ft {
	case onepassword.ItemFieldTypeMonthYear:
		if len(s) == 6 && isAllDigits(s) {
			return s[4:6] + "/" + s[0:4]
		}
	case onepassword.ItemFieldTypeDate:
		if sec, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.Unix(sec, 0).UTC().Format("2006-01-02")
		}
	}
	return v
}

// sdkValueToConnect converts SDK MONTH_YEAR (MM/YYYY) and DATE (YYYY-MM-DD)
// values back to Connect's YYYYMM and unix-second strings.
func sdkValueToConnect(ft onepassword.ItemFieldType, v string) string {
	s := strings.TrimSpace(v)
	switch ft {
	case onepassword.ItemFieldTypeMonthYear:
		if len(s) == 7 && s[2] == '/' && isAllDigits(s[0:2]) && isAllDigits(s[3:7]) {
			return s[3:7] + s[0:2]
		}
	case onepassword.ItemFieldTypeDate:
		if parsed, err := time.Parse("2006-01-02", s); err == nil {
			return strconv.FormatInt(parsed.UTC().Unix(), 10)
		}
	}
	return v
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func sdkItemToConnect(item onepassword.Item) opconnect.Item {
	cat := sdkCategoryToConnect(item.Category)
	sections := make([]opconnect.Section, 0, len(item.Sections))
	secByID := make(map[string]opconnect.Section, len(item.Sections))
	for _, s := range item.Sections {
		cs := opconnect.Section{ID: s.ID, Label: s.Title}
		sections = append(sections, cs)
		secByID[s.ID] = cs
	}

	fields := make([]opconnect.Field, 0, len(item.Fields)+len(item.Websites)+1)
	for _, f := range item.Fields {
		cf := opconnect.Field{
			ID:    f.ID,
			Label: f.Title,
			Type:  sdkFieldTypeToConnect(f.FieldType),
			Value: sdkValueToConnect(f.FieldType, f.Value),
		}
		if f.SectionID != nil && *f.SectionID != "" {
			if sec, ok := secByID[*f.SectionID]; ok {
				secCopy := sec
				cf.Section = &secCopy
			} else {
				cf.Section = &opconnect.Section{ID: *f.SectionID}
			}
		}
		if cat == "LOGIN" {
			switch strings.ToLower(f.ID) {
			case "username":
				cf.Purpose = "USERNAME"
			case "password":
				cf.Purpose = "PASSWORD"
			}
		} else if cat == "PASSWORD" && strings.ToLower(f.ID) == "password" {
			cf.Purpose = "PASSWORD"
		}
		fields = append(fields, cf)
	}
	if item.Notes != "" {
		fields = append(fields, opconnect.Field{
			ID:      "notesPlain",
			Label:   "notesPlain",
			Type:    "STRING",
			Purpose: "NOTES",
			Value:   item.Notes,
		})
	}
	for i, w := range item.Websites {
		label := w.Label
		if label == "" {
			if i == 0 {
				label = "website"
			} else {
				label = fmt.Sprintf("website_%d", i+1)
			}
		}
		fields = append(fields, opconnect.Field{
			ID:    fmt.Sprintf("__opsdk_website_%d", i),
			Label: label,
			Type:  "URL",
			Value: w.URL,
		})
	}

	files := make([]opconnect.File, 0, len(item.Files)+1)
	for _, f := range item.Files {
		cf := opconnect.File{
			ID:   f.Attributes.ID,
			Name: f.Attributes.Name,
			Size: int64(f.Attributes.Size),
		}
		if f.SectionID != "" {
			if sec, ok := secByID[f.SectionID]; ok {
				secCopy := sec
				cf.Section = &secCopy
			} else {
				cf.Section = &opconnect.Section{ID: f.SectionID}
			}
		}
		files = append(files, cf)
	}
	if item.Document != nil {
		files = append(files, opconnect.File{
			ID:   item.Document.ID,
			Name: item.Document.Name,
			Size: int64(item.Document.Size),
		})
	}

	return opconnect.Item{
		ID:       item.ID,
		Title:    item.Title,
		Vault:    opconnect.Vault{ID: item.VaultID},
		Fields:   fields,
		Files:    files,
		Tags:     item.Tags,
		Version:  int(item.Version),
		Category: cat,
		Sections: sections,
	}
}

func connectFieldsToSDK(in *opconnect.Item, existing *onepassword.Item) (
	fields []onepassword.ItemField,
	sections []onepassword.ItemSection,
	websites []onepassword.Website,
	notes *string,
) {
	seenSec := make(map[string]bool)
	existingFieldsByID := make(map[string]onepassword.ItemField)
	if existing != nil {
		for _, s := range existing.Sections {
			if s.ID != "" && !seenSec[s.ID] {
				seenSec[s.ID] = true
				sections = append(sections, s)
			}
		}
		for _, ef := range existing.Fields {
			existingFieldsByID[ef.ID] = ef
		}
		websites = append([]onepassword.Website(nil), existing.Websites...)
	}
	for _, s := range in.Sections {
		if s.ID == "" || seenSec[s.ID] {
			continue
		}
		seenSec[s.ID] = true
		sections = append(sections, onepassword.ItemSection{ID: s.ID, Title: s.Label})
	}

	for _, f := range in.Fields {
		if f.Purpose == "NOTES" || f.ID == "notesPlain" {
			v := f.Value
			notes = &v
			continue
		}
		// Map synthetic website fields back onto the SDK Websites slice cleanly.
		if strings.HasPrefix(f.ID, "__opsdk_website_") {
			idxStr := strings.TrimPrefix(f.ID, "__opsdk_website_")
			if idx, err := strconv.Atoi(idxStr); err == nil && idx >= 0 {
				if idx < len(websites) {
					websites[idx].URL = f.Value
					if f.Label != "" {
						websites[idx].Label = f.Label
					}
				} else {
					websites = append(websites, onepassword.Website{
						URL:   f.Value,
						Label: f.Label,
					})
				}
			}
			continue
		}
		// Handle new website/url fields added to Login items.
		normLabel := strings.ToLower(strings.TrimSpace(f.Label))
		if existing == nil && (in.Category == "LOGIN" || in.Category == "") && (normLabel == "url" || normLabel == "website") {
			websites = append(websites, onepassword.Website{URL: f.Value, Label: f.Label})
			continue
		}

		// Preserve existing Address, Unsupported, or Details-carrying fields losslessly.
		if ef, ok := existingFieldsByID[f.ID]; ok {
			isStructured := ef.FieldType == onepassword.ItemFieldTypeAddress ||
				ef.FieldType == onepassword.ItemFieldTypeUnsupported ||
				ef.Details != nil
			if isStructured && (strings.EqualFold(f.Type, "STRING") || strings.EqualFold(f.Type, "ADDRESS")) {
				// Keep exact SDK representation when Connect cannot losslessly represent Details.
				fields = append(fields, ef)
				continue
			}
			ft := connectFieldTypeToSDK(f.Type)
			if strings.EqualFold(f.Type, "STRING") && ef.FieldType != onepassword.ItemFieldTypeText {
				ft = ef.FieldType
			}
			sf := ef
			sf.Title = f.Label
			if sf.Title == "" {
				sf.Title = ef.Title
			}
			sf.FieldType = ft
			sf.Value = connectValueToSDK(ft, f.Value)
			if f.Section != nil && f.Section.ID != "" {
				sid := f.Section.ID
				sf.SectionID = &sid
				if !seenSec[sid] {
					seenSec[sid] = true
					sections = append(sections, onepassword.ItemSection{ID: sid, Title: f.Section.Label})
				}
			}
			fields = append(fields, sf)
			continue
		}

		ft := connectFieldTypeToSDK(f.Type)
		sf := onepassword.ItemField{
			ID:        f.ID,
			Title:     f.Label,
			FieldType: ft,
			Value:     connectValueToSDK(ft, f.Value),
		}
		if sf.Title == "" {
			sf.Title = sf.ID
		}
		if sf.ID == "" {
			sf.ID = sf.Title
		}
		if f.Section != nil && f.Section.ID != "" {
			sid := f.Section.ID
			sf.SectionID = &sid
			if !seenSec[sid] {
				seenSec[sid] = true
				sections = append(sections, onepassword.ItemSection{ID: sid, Title: f.Section.Label})
			}
		}
		fields = append(fields, sf)
	}
	return fields, sections, websites, notes
}

func connectItemToCreateParams(vaultID string, in *opconnect.Item) onepassword.ItemCreateParams {
	fields, sections, websites, notes := connectFieldsToSDK(in, nil)
	return onepassword.ItemCreateParams{
		Category: connectCategoryToSDK(in.Category),
		VaultID:  vaultID,
		Title:    in.Title,
		Fields:   fields,
		Sections: sections,
		Websites: websites,
		Notes:    notes,
		Tags:     in.Tags,
	}
}

func mergeConnectItemIntoSDK(existing onepassword.Item, in *opconnect.Item) onepassword.Item {
	fields, sections, websites, notes := connectFieldsToSDK(in, &existing)
	updated := existing
	if strings.TrimSpace(in.Title) != "" {
		updated.Title = in.Title
	}
	if in.Fields != nil {
		updated.Fields = fields
	}
	if len(sections) > 0 {
		updated.Sections = sections
	}
	updated.Websites = websites
	if notes != nil {
		updated.Notes = *notes
	}
	if in.Tags != nil {
		updated.Tags = in.Tags
	}
	return updated
}

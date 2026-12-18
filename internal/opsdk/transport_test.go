package opsdk

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	onepassword "github.com/1password/onepassword-sdk-go"

	"github.com/nerveband/secret-gate/internal/opconnect"
)

type fakeSDK struct {
	vaults   map[string]onepassword.VaultOverview
	items    map[string]map[string]onepassword.Item
	files    map[string][]byte
	readOnly bool
	nextID   int
}

func newFakeSDK() *fakeSDK {
	return &fakeSDK{
		vaults: map[string]onepassword.VaultOverview{
			"v1": {ID: "v1", Title: "Vault Alpha"},
			"v2": {ID: "v2", Title: "Vault Beta"},
		},
		items: map[string]map[string]onepassword.Item{
			"v1": {
				"i1": {
					ID:       "i1",
					VaultID:  "v1",
					Title:    "Example API Key",
					Category: onepassword.ItemCategoryAPICredentials,
					Notes:    "Scoped key",
					Version:  1,
					Fields: []onepassword.ItemField{
						{ID: "credential", Title: "credential", FieldType: onepassword.ItemFieldTypeConcealed, Value: "top-secret-123"},
						{ID: "hostname", Title: "hostname", FieldType: onepassword.ItemFieldTypeText, Value: "api.example.com"},
					},
					Files: []onepassword.ItemFile{
						{
							Attributes: onepassword.FileAttributes{ID: "f1", Name: "f2", Size: 10},
							SectionID:  "attachments",
							FieldID:    "f1",
						},
						{
							Attributes: onepassword.FileAttributes{ID: "f2", Name: "cert.pem", Size: 10},
							SectionID:  "attachments",
							FieldID:    "f2",
						},
					},
				},
				"i_login": {
					ID:       "i_login",
					VaultID:  "v1",
					Title:    "Example Portal",
					Category: onepassword.ItemCategoryLogin,
					Version:  2,
					Fields: []onepassword.ItemField{
						{ID: "username", Title: "username", FieldType: onepassword.ItemFieldTypeText, Value: "alice@example.com"},
						{ID: "password", Title: "password", FieldType: onepassword.ItemFieldTypeConcealed, Value: "pw1"},
					},
					Websites: []onepassword.Website{
						{URL: "https://old.example.com", Label: "website"},
					},
				},
				"i_card": {
					ID:       "i_card",
					VaultID:  "v1",
					Title:    "Example Card",
					Category: onepassword.ItemCategoryCreditCard,
					Version:  3,
					Fields: []onepassword.ItemField{
						{ID: "expiry", Title: "expiry date", FieldType: onepassword.ItemFieldTypeMonthYear, Value: "08/2027"},
						{
							ID:        "billing_address",
							Title:     "billing address",
							FieldType: onepassword.ItemFieldTypeAddress,
							Value:     "123 Main St",
							Details:   &onepassword.ItemFieldDetails{},
						},
					},
				},
				"i_arch": {
					ID:       "i_arch",
					VaultID:  "v1",
					Title:    "Old Archived Key",
					Category: onepassword.ItemCategoryAPICredentials,
				},
			},
			"v2": {},
		},
		files: map[string][]byte{
			"v1/i1/f1": []byte("WRONG-FILE"),
			"v1/i1/f2": []byte("CERT-BYTES"),
		},
	}
}

func (f *fakeSDK) ListVaults(context.Context) ([]onepassword.VaultOverview, error) {
	out := make([]onepassword.VaultOverview, 0, len(f.vaults))
	for _, v := range f.vaults {
		out = append(out, v)
	}
	return out, nil
}

func (f *fakeSDK) ListItems(_ context.Context, vaultID string) ([]onepassword.ItemOverview, error) {
	m, ok := f.items[vaultID]
	if !ok {
		return nil, errors.New("vault not found")
	}
	var out []onepassword.ItemOverview
	for _, it := range m {
		state := onepassword.ItemStateActive
		if it.ID == "i_arch" {
			state = onepassword.ItemStateArchived
		}
		out = append(out, onepassword.ItemOverview{
			ID:       it.ID,
			VaultID:  it.VaultID,
			Title:    it.Title,
			Category: it.Category,
			State:    state,
		})
	}
	return out, nil
}

func (f *fakeSDK) GetItem(_ context.Context, vaultID, itemID string) (onepassword.Item, error) {
	m, ok := f.items[vaultID]
	if !ok {
		return onepassword.Item{}, errors.New("vault not found")
	}
	it, ok := m[itemID]
	if !ok {
		return onepassword.Item{}, errors.New("item not found")
	}
	return it, nil
}

func (f *fakeSDK) CreateItem(_ context.Context, params onepassword.ItemCreateParams) (onepassword.Item, error) {
	if f.readOnly {
		return onepassword.Item{}, errors.New("forbidden: read-only service account")
	}
	f.nextID++
	id := "created_" + string(rune('0'+f.nextID))
	notes := ""
	if params.Notes != nil {
		notes = *params.Notes
	}
	it := onepassword.Item{
		ID:       id,
		VaultID:  params.VaultID,
		Title:    params.Title,
		Category: params.Category,
		Fields:   params.Fields,
		Sections: params.Sections,
		Websites: params.Websites,
		Notes:    notes,
		Tags:     params.Tags,
		Version:  1,
	}
	f.items[params.VaultID][id] = it
	return it, nil
}

func (f *fakeSDK) PutItem(_ context.Context, item onepassword.Item) (onepassword.Item, error) {
	if f.readOnly {
		return onepassword.Item{}, errors.New("forbidden: read-only service account")
	}
	item.Version++
	f.items[item.VaultID][item.ID] = item
	return item, nil
}

func (f *fakeSDK) ReadFile(_ context.Context, vaultID, itemID string, attr onepassword.FileAttributes) ([]byte, error) {
	b, ok := f.files[vaultID+"/"+itemID+"/"+attr.ID]
	if !ok {
		return nil, errors.New("file not found")
	}
	return b, nil
}

func TestTransportEndToEndAndRegressions(t *testing.T) {
	fake := newFakeSDK()
	tr := NewTransportWithBackend(fake)
	client := opconnect.NewWithHTTPClient("http://opsdk.local", "sdk", &http.Client{Transport: tr})

	if err := client.HealthCheck(); err != nil {
		t.Fatalf("HealthCheck failed: %v", err)
	}

	vaults, err := client.GetVaults()
	if err != nil || len(vaults) != 2 {
		t.Fatalf("expected 2 vaults, got %v (err=%v)", vaults, err)
	}

	// Regression: archived items are skipped in search.
	results, err := client.SearchSecrets("Archived", 5)
	if err != nil || len(results) != 0 {
		t.Fatalf("expected archived item skipped, got %v err=%v", results, err)
	}

	// Regression: empty title must NEVER return another item's secret.
	if vals, err := client.GetSecret("Vault Alpha", ""); err == nil {
		t.Fatalf("expected error on empty title, got %#v", vals)
	}

	// Regression: strict file ID match (f1 is named "f2", must download f2 = CERT-BYTES).
	fi, content, err := client.ReadFile("Vault Alpha", "Example API Key", "cert.pem", 1024)
	if err != nil || fi.ID != "f2" || string(content) != "CERT-BYTES" {
		t.Fatalf("ReadFile returned wrong file: fi=%+v content=%q err=%v", fi, string(content), err)
	}

	// Regression: CheckWriteCapability fails closed (unverified) for SDK backend,
	// never falsely claiming Allowed for read-only accounts.
	fake.readOnly = true
	if capRes := client.CheckWriteCapability("Vault Beta"); capRes.Allowed {
		t.Fatalf("read-only SDK account must not report write capability allowed: %+v", capRes)
	}
	fake.readOnly = false

	// Regression: website edits persist on PUT updates.
	if _, err := client.PutItem("Vault Alpha", "Example Portal", "update", "", map[string]string{
		"website": "https://new.example.com",
	}); err != nil {
		t.Fatalf("website update failed: %v", err)
	}
	if got := fake.items["v1"]["i_login"].Websites[0].URL; got != "https://new.example.com" {
		t.Fatalf("website edit dropped: got %q, want https://new.example.com", got)
	}

	// Regression: credit card MONTH_YEAR converts YYYYMM <-> MM/YYYY and preserves Address + Details.
	if _, err := client.PutItem("Vault Alpha", "Example Card", "update", "", map[string]string{
		"expiry date": "09/2029",
	}); err != nil {
		t.Fatalf("card update failed: %v", err)
	}
	card := fake.items["v1"]["i_card"]
	var gotExpiry string
	var gotAddr *onepassword.ItemField
	for i := range card.Fields {
		if card.Fields[i].ID == "expiry" {
			gotExpiry = card.Fields[i].Value
		}
		if card.Fields[i].ID == "billing_address" {
			gotAddr = &card.Fields[i]
		}
	}
	if gotExpiry != "09/2029" {
		t.Fatalf("card expiry stored in wrong SDK format: got %q, want 09/2029", gotExpiry)
	}
	if gotAddr == nil || gotAddr.FieldType != onepassword.ItemFieldTypeAddress || gotAddr.Details == nil || gotAddr.Value != "123 Main St" {
		t.Fatalf("card address field or Details destroyed: %+v", gotAddr)
	}

	// Regression: optimistic concurrency returns 409 Conflict on stale version.
	staleReq, _ := http.NewRequest(http.MethodPut, "http://opsdk.local/v1/vaults/v1/items/i_login", strings.NewReader(`{"title":"Example Portal","version":1,"fields":[]}`))
	resp, err := tr.RoundTrip(staleReq)
	if err != nil || resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on stale PUT version, got status=%d err=%v", resp.StatusCode, err)
	}

	// Regression: malformed filter returns 400 Bad Request instead of failing open.
	badFilterReq, _ := http.NewRequest(http.MethodGet, "http://opsdk.local/v1/vaults/v1/items?filter=title+eq+%22", nil)
	resp2, err := tr.RoundTrip(badFilterReq)
	if err != nil || resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed filter, got status=%d err=%v", resp2.StatusCode, err)
	}
}

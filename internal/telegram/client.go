package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/nerveband/secret-gate/internal/health"
	"github.com/nerveband/secret-gate/internal/logger"
	"github.com/nerveband/secret-gate/internal/models"
	"github.com/nerveband/secret-gate/internal/tz"
	"github.com/nerveband/secret-gate/internal/writegrant"
)

// CallbackHandler is called when a callback query is received from polling
type CallbackHandler func(callback *CallbackQuery)

// MessageHandler is called when a text message is received from polling
type MessageHandler func(message *Message)

// Client wraps the Telegram Bot API
type Client struct {
	token        string
	chatID       int64
	httpClient   *http.Client
	baseURL      string
	lastUpdateID int64
	// silent reports whether outgoing messages should arrive without a push
	// notification. It is read on every send so /set takes effect at once.
	silent func() bool
	// pollClient has the longer timeout long polling needs.
	pollClient *http.Client
	// healthHook receives nil on successful Bot API calls and the sanitized
	// transport error on failures.
	healthHook func(error)
}

// Message represents a Telegram message, sent or received.
type Message struct {
	MessageID int    `json:"message_id"`
	From      *User  `json:"from,omitempty"`
	Chat      Chat   `json:"chat"`
	Date      int64  `json:"date"`
	Text      string `json:"text,omitempty"`
	// ForwardOrigin is set on forwarded messages; ViaBot on inline-bot ones.
	// Neither is ever accepted as a command.
	ForwardOrigin json.RawMessage `json:"forward_origin,omitempty"`
	ViaBot        *User           `json:"via_bot,omitempty"`
}

// Chat represents a Telegram chat
type Chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type,omitempty"`
}

// InlineKeyboardButton represents an inline keyboard button
type InlineKeyboardButton struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
	URL          string `json:"url,omitempty"`
}

// InlineKeyboardMarkup represents an inline keyboard
type InlineKeyboardMarkup struct {
	InlineKeyboard [][]InlineKeyboardButton `json:"inline_keyboard"`
}

// SendMessageRequest represents a request to send a message
type SendMessageRequest struct {
	ChatID              int64                 `json:"chat_id"`
	Text                string                `json:"text"`
	ParseMode           string                `json:"parse_mode,omitempty"`
	ReplyMarkup         *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
	ReplyParameters     *ReplyParameters      `json:"reply_parameters,omitempty"`
	DisableNotification bool                  `json:"disable_notification,omitempty"`
}

// ReplyParameters makes a message a reply, so Telegram links it to the original.
type ReplyParameters struct {
	MessageID                int  `json:"message_id"`
	AllowSendingWithoutReply bool `json:"allow_sending_without_reply"`
}

// EditMessageTextRequest represents a request to edit a message
type EditMessageTextRequest struct {
	ChatID      int64                 `json:"chat_id"`
	MessageID   int                   `json:"message_id"`
	Text        string                `json:"text"`
	ParseMode   string                `json:"parse_mode,omitempty"`
	ReplyMarkup *InlineKeyboardMarkup `json:"reply_markup,omitempty"`
}

// APIResponse represents a Telegram API response
type APIResponse struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result,omitempty"`
	Description string          `json:"description,omitempty"`
	ErrorCode   int             `json:"error_code,omitempty"`
}

// CallbackQuery represents a callback query from inline button press
type CallbackQuery struct {
	ID      string   `json:"id"`
	From    User     `json:"from"`
	Message *Message `json:"message,omitempty"`
	Data    string   `json:"data"`
}

// User represents a Telegram user
type User struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name,omitempty"`
	Username  string `json:"username,omitempty"`
}

// Update represents an incoming Telegram update
type Update struct {
	UpdateID      int64          `json:"update_id"`
	CallbackQuery *CallbackQuery `json:"callback_query,omitempty"`
	Message       *Message       `json:"message,omitempty"`
}

// New creates a new Telegram client with crisp dial/TLS timeouts and backoff support.
func New(token string, chatID int64) *Client {
	pollTransport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 35 * time.Second,
		IdleConnTimeout:       45 * time.Second,
	}
	return &Client{
		token:      token,
		chatID:     chatID,
		baseURL:    "https://api.telegram.org/bot" + token,
		httpClient: health.NewHTTPClient(15 * time.Second),
		pollClient: &http.Client{Transport: pollTransport, Timeout: 35 * time.Second},
	}
}

// SetHealthHook registers a callback invoked with nil when Telegram responds
// and with a sanitized error when a transport or 5xx error occurs.
func (c *Client) SetHealthHook(fn func(error)) {
	c.healthHook = fn
}

func (c *Client) recordHealth(err error) {
	if c.healthHook != nil {
		c.healthHook(err)
	}
}

// HealthCheck verifies Telegram Bot API reachability via getMe using ctx.
func (c *Client) HealthCheck(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/getMe", nil)
	if err != nil {
		return fmt.Errorf("creating health request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.httpClient.CloseIdleConnections()
		return fmt.Errorf("checking Telegram Bot API: %w", transportError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("telegram health status %d", resp.StatusCode)
	}
	return nil
}

// SendApprovalRequest sends an approval request message with approve/deny buttons.
// ttls configures the timed windows offered on the approval card.
func (c *Client) SendApprovalRequest(req *models.ApprovalRequest, webhookBaseURL string, ttls models.WindowTTLs) (int, error) {
	return c.sendMessage(SendMessageRequest{
		ChatID:      c.chatID,
		Text:        approvalMessage(req),
		ParseMode:   "HTML",
		ReplyMarkup: approvalKeyboard(req, ttls),
	})
}

func approvalMessage(req *models.ApprovalRequest) string {
	var b strings.Builder
	b.WriteString("🔐 1Password access request\n\n")
	if headline := cardHeadline(req); headline != "" {
		b.WriteString("💳 <b>" + html.EscapeString(headline) + "</b>\n\n")
	}
	b.WriteString("Action:\n")
	b.WriteString(actionDescription(req))
	if req.AwaitingOwner() {
		if req.EntryURL == "" {
			b.WriteString("\n\nThe entry link is unavailable. Deny this request and ask the agent to resubmit.")
		} else {
			b.WriteString("\n\n✍️ Tap \"Enter values\" to type the requested values on this device (Tailscale). Saving the page approves the write; the agent never sees them.")
		}
	} else if req.Sensitive {
		b.WriteString("\n\nCard requests are approved one at a time (no windows).")
	}
	writeReason(&b, req)
	writeRequester(&b, req)
	if req.WindowNote != "" {
		b.WriteString("\n\nℹ️ Window open, not covering this request: " + html.EscapeString(req.WindowNote))
	}
	b.WriteString("\n\nExpires: ")
	b.WriteString(tz.Clock(req.ExpiresAt))
	b.WriteString("\nRequest: <code>")
	b.WriteString(html.EscapeString(req.ID))
	b.WriteString("</code>")
	return b.String()
}

// cardHeadline is "Approve $412.30 at aa.com checkout, Visa ending 1111,
// expires 08/2027" for card reads, so the approver sees the charge and where
// the card is used.
func cardHeadline(req *models.ApprovalRequest) string {
	return req.CardLine()
}

func approvedMessage(req *models.ApprovalRequest, approver, scope string) string {
	requester := firstNonEmpty(req.Context.Provider, req.Context.Runtime, req.RequesterMachine, "The requester")
	return "✅ Approved: " + purposeSuffix(req) + "\n\n" +
		html.EscapeString(requester) + " may " + strings.ToLower(actionSummary(req)) + " for the " +
		html.EscapeString(firstNonEmpty(req.Context.Project, "unspecified")) + " project." +
		reasonBlock(req) + "\n\nApproved by: @" + html.EscapeString(approver) +
		"\nScope: " + html.EscapeString(scope) + "\nRequest: <code>" + html.EscapeString(req.ID) + "</code>"
}

func deniedMessage(req *models.ApprovalRequest, denier string) string {
	return "❌ Denied: " + purposeSuffix(req) + reasonBlock(req) +
		"\n\nDenied by: @" + html.EscapeString(denier) +
		"\nRequest: <code>" + html.EscapeString(req.ID) + "</code>"
}

func blockedWriteMessage(req *models.ApprovalRequest, detail string) string {
	return "⛔ Write request blocked\n\nCannot " + strings.ToLower(actionDescription(req)) + ".\n" +
		html.EscapeString(detail) + reasonBlock(req) + requesterBlock(req)
}

func actionDescription(req *models.ApprovalRequest) string {
	if req.IsWrite() {
		return actionSummary(req) + "\n" + writeDetails(req)
	}
	return actionSummary(req) + "\nVault: " + html.EscapeString(req.Vault) + attachmentLines(req)
}

// agentLabels are the labels whose values the agent sent.
func agentLabels(m models.ItemMutation) []string {
	owner := make(map[string]bool, len(m.OwnerFields))
	for _, l := range m.OwnerFields {
		owner[l] = true
	}
	var out []string
	for _, l := range m.Labels() {
		if !owner[l] {
			out = append(out, l)
		}
	}
	return out
}

// categoryName names the item type for the approver once the server has
// resolved it; it is empty otherwise.
func categoryName(m models.ItemMutation) string {
	switch m.TargetCategory {
	case "":
		return ""
	case "CREDIT_CARD":
		return "💳 credit card"
	case "API_CREDENTIAL":
		return "API credential"
	default:
		return strings.ToLower(strings.ReplaceAll(m.TargetCategory, "_", " "))
	}
}

// attachmentLines lists requested attachments by name and size, never content.
func attachmentLines(req *models.ApprovalRequest) string {
	var lines []string
	for _, s := range req.Secrets {
		for _, a := range s.Attachments {
			lines = append(lines, "📎 "+html.EscapeString(a.Name)+" ("+humanSize(a.Size)+")")
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\nAttachments:\n" + strings.Join(lines, "\n")
}

// fileList names files to attach with their sizes, never their content.
func fileList(files []models.FileUpload) string {
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, f.Name+" ("+humanSize(f.Size)+")")
	}
	return html.EscapeString(strings.Join(names, ", "))
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func actionSummary(req *models.ApprovalRequest) string {
	if req.IsWrite() {
		vault := " in the \"" + html.EscapeString(req.Vault) + "\" vault"
		if len(req.Mutations) == 1 {
			m := req.Mutations[0]
			return operationVerb(m.Operation) + " \"" + html.EscapeString(m.Item) + "\"" + vault
		}
		return fmt.Sprintf("Write %d items", len(req.Mutations)) + vault
	}
	name := firstNonEmpty(req.SecretName, "item")
	if len(req.Secrets) > 0 {
		name = req.Secrets[0].SecretName
	}
	fields := "all fields"
	if len(req.Secrets) > 0 && len(req.Secrets[0].Fields) > 0 {
		fields = strings.Join(req.Secrets[0].Fields, ", ")
	}
	return "Read " + html.EscapeString(fields) + " from \"" + html.EscapeString(name) + "\""
}

// writeDetails lists each write's item, field labels, and file names with
// sizes. Values and file content are never shown.
func writeDetails(req *models.ApprovalRequest) string {
	if len(req.Mutations) == 1 {
		m := req.Mutations[0]
		var lines []string
		if c := categoryName(m); c != "" {
			lines = append(lines, "Type: "+html.EscapeString(c))
		}
		if labels := agentLabels(m); len(labels) > 0 {
			lines = append(lines, "Fields: "+html.EscapeString(strings.Join(labels, ", ")))
		}
		if len(m.OwnerFields) > 0 {
			lines = append(lines, "✍️ You enter: "+html.EscapeString(strings.Join(m.OwnerFields, ", ")))
		}
		if len(m.Files) > 0 {
			lines = append(lines, "📎 Files: "+fileList(m.Files))
		}
		return strings.Join(lines, "\n")
	}
	lines := make([]string, 0, len(req.Mutations))
	for _, m := range req.Mutations {
		var parts []string
		if labels := agentLabels(m); len(labels) > 0 {
			parts = append(parts, "fields: "+html.EscapeString(strings.Join(labels, ", ")))
		}
		if len(m.OwnerFields) > 0 {
			parts = append(parts, "you enter: "+html.EscapeString(strings.Join(m.OwnerFields, ", ")))
		}
		if len(m.Files) > 0 {
			parts = append(parts, "files: "+fileList(m.Files))
		}
		lines = append(lines, "• "+operationVerb(m.Operation)+" \""+html.EscapeString(m.Item)+"\" ("+strings.Join(parts, "; ")+")")
	}
	return strings.Join(lines, "\n")
}

func operationVerb(operation string) string {
	if operation == "update" {
		return "Update"
	}
	return "Create"
}

func approvalKeyboard(req *models.ApprovalRequest, ttls models.WindowTTLs) *InlineKeyboardMarkup {
	deny := []InlineKeyboardButton{{Text: "❌ Deny", CallbackData: "deny:" + req.ID}}
	if req.AwaitingOwner() {
		if req.EntryURL == "" {
			return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{deny}}
		}
		return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{{Text: "✍️ Enter values", URL: req.EntryURL}}, deny}}
	}
	approveText := "✅ Approve once"
	if req.Context.Amount != "" && !req.IsWrite() {
		approveText = "✅ Approve " + req.Context.Amount
	}
	// Each button gets its own full-width row with a concise label so nothing
	// truncates on narrow phone screens or larger font sizes.
	rows := [][]InlineKeyboardButton{{{Text: approveText, CallbackData: "approve:" + req.ID}}}
	if req.Sensitive || (ttls.Read <= 0 && ttls.Write <= 0) {
		rows = append(rows, deny)
		return &InlineKeyboardMarkup{InlineKeyboard: rows}
	}
	if !req.IsWrite() && ttls.Read > 0 {
		rows = append(rows, []InlineKeyboardButton{{
			Text:         "✅ Reads " + formatDurationLabel(ttls.Read),
			CallbackData: "approve_window:" + req.ID,
		}})
	}
	if ttls.Write > 0 {
		rows = append(rows, []InlineKeyboardButton{{
			Text:         "✅ Writes " + formatDurationLabel(ttls.Write),
			CallbackData: "approve_writes:" + req.ID,
		}})
	}
	if rw := ttls.ReadWrite(); rw > 0 {
		rows = append(rows, []InlineKeyboardButton{{
			Text:         "✅ Reads + writes " + formatDurationLabel(rw),
			CallbackData: "approve_read_write:" + req.ID,
		}})
	}
	rows = append(rows, deny)
	return &InlineKeyboardMarkup{InlineKeyboard: rows}
}

func revokeKeyboard(windowID string) *InlineKeyboardMarkup {
	return revokeKeyboardWithLabel(windowID, "🛑 Revoke write window")
}

func revokeKeyboardWithLabel(windowID, label string) *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{InlineKeyboard: [][]InlineKeyboardButton{{{Text: label, CallbackData: "revoke_window:" + windowID}}}}
}

// windowScope describes who a write window covers, for the approver.
func windowScope(scope writegrant.Scope) string {
	who := firstNonEmpty(scope.Machine, scope.IP, "the requester")
	if scope.AgentID != "" {
		who += " (agent " + scope.AgentID + ")"
	}
	return "new items from " + who + " in \"" + scope.Vault + "\""
}

func approvedReadWindowMessage(req *models.ApprovalRequest, approver string, expiresAt time.Time) string {
	return approvedMessage(req, approver, "This request, plus covered reads until "+tz.Clock(expiresAt)+
		". Does not cover writes, cards, passkeys, files, or Secret Gate credentials.")
}

func approvedWriteWindowMessage(req *models.ApprovalRequest, approver string, window writegrant.Window) string {
	return approvedMessage(req, approver, "This request, plus writes ("+windowScope(window.Scope)+") until "+tz.Clock(window.ExpiresAt)+
		". Updates are covered only for items written under this approval. Does not cover reads.")
}

func approvedReadWriteWindowMessage(req *models.ApprovalRequest, approver string, window writegrant.Window) string {
	return approvedMessage(req, approver, "This request, plus covered reads and writes ("+windowScope(window.Scope)+") until "+tz.Clock(window.ExpiresAt)+
		". Write updates are covered only for items written under this approval. Excludes cards, passkeys, files, and Secret Gate credentials.")
}

func autoApprovedWriteMessage(req *models.ApprovalRequest, match writegrant.Match) string {
	scope := "Follow-up to request " + match.Source + " until " + tz.Clock(match.ExpiresAt)
	if match.Kind == models.AutoApprovedWriteWindow {
		scope = "Write window until " + tz.Clock(match.ExpiresAt) + " (opened by request " + match.Source + ")"
	}
	requester := firstNonEmpty(req.Context.Provider, req.Context.Runtime, req.RequesterMachine, "The requester")
	return "✅ Auto-approved write: " + purposeSuffix(req) + "\n\n" +
		html.EscapeString(requester) + " may " + strings.ToLower(actionSummary(req)) + " for the " +
		html.EscapeString(firstNonEmpty(req.Context.Project, "unspecified")) + " project.\n" + writeDetails(req) +
		reasonBlock(req) + "\n\nApproved by: @" + html.EscapeString(match.Approver) +
		"\nScope: " + html.EscapeString(scope) + "\nRequest: <code>" + html.EscapeString(req.ID) + "</code>"
}

func reminderMessage(req *models.ApprovalRequest) string {
	return "⏰ Write approval expires at " + tz.Clock(req.ExpiresAt) + "\n\n" + actionDescription(req) +
		"\n\nTap Approve on the request above. After expiry the agent has to submit the values again." +
		"\nRequest: <code>" + html.EscapeString(req.ID) + "</code>"
}

func expiredMessage(req *models.ApprovalRequest) string {
	outcome := "No secret was released."
	if req.IsWrite() {
		outcome = "Nothing was written. The agent has to submit a new request."
	}
	return "⌛ Expired: " + purposeSuffix(req) + "\n\n" + actionDescription(req) + reasonBlock(req) +
		"\n\n" + outcome + "\nRequest: <code>" + html.EscapeString(req.ID) + "</code>"
}

func windowRevokedMessage(window writegrant.Window, revoker string, dropped int) string {
	return "🛑 Write window revoked by @" + html.EscapeString(revoker) + "\n\nScope: " + html.EscapeString(windowScope(window.Scope)) +
		fmt.Sprintf("\nFollow-up grants removed: %d", dropped) +
		"\nOpened by request: <code>" + html.EscapeString(window.SourceRequestID) + "</code>"
}

func readWindowRevokedMessage(windowID, revoker string) string {
	return "🛑 Read window revoked by @" + html.EscapeString(revoker) +
		"\nWindow: <code>" + html.EscapeString(windowID) + "</code>"
}

func readWriteWindowRevokedMessage(window writegrant.Window, revoker string, dropped int) string {
	return "🛑 Reads + writes window revoked by @" + html.EscapeString(revoker) + "\n\nWrite scope: " + html.EscapeString(windowScope(window.Scope)) +
		fmt.Sprintf("\nFollow-up grants removed: %d", dropped) +
		"\nOpened by request: <code>" + html.EscapeString(window.SourceRequestID) + "</code>"
}

func writeReason(b *strings.Builder, req *models.ApprovalRequest) {
	b.WriteString(reasonBlock(req))
}

func reasonBlock(req *models.ApprovalRequest) string {
	reason := firstNonEmpty(req.Reason, req.Context.Task, "No reason provided.")
	purpose := ""
	if req.Context.Purpose != "" {
		purpose = "\n\nPurpose:\n<b>" + html.EscapeString(req.Context.Purpose) + "</b>"
	}
	if req.Context.Amount != "" {
		purpose += "\n\nAmount:\n<b>" + html.EscapeString(req.Context.Amount) + "</b>"
	}
	return purpose + "\n\nReason:\n<b>" + html.EscapeString(reason) + "</b>"
}

func writeRequester(b *strings.Builder, req *models.ApprovalRequest) {
	b.WriteString(requesterBlock(req))
}

func requesterBlock(req *models.ApprovalRequest) string {
	values := [][2]string{
		{"Runtime", req.Context.Runtime},
		{"Provider", req.Context.Provider},
		{"Model", req.Context.Model},
		{"Thinking", req.Context.Think},
		{"Project", req.Context.Project},
	}
	var lines []string
	for _, value := range values {
		if value[1] != "" {
			lines = append(lines, value[0]+": "+html.EscapeString(value[1]))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\nRequested by:\n" + strings.Join(lines, "\n")
}

func purposeSuffix(req *models.ApprovalRequest) string {
	text := firstNonEmpty(cardHeadline(req), req.Context.Task, req.Reason, req.Action, "request")
	text = strings.Join(strings.Fields(text), " ")
	text = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(text, "."), "!"), "?")
	runes := []rune(text)
	for i, r := range runes {
		if unicode.IsLetter(r) {
			runes[i] = unicode.ToLower(r)
			break
		}
	}
	if len(runes) > 72 {
		runes = append(runes[:71], '…')
	}
	return html.EscapeString(string(runes))
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func formatDurationLabel(d time.Duration) string {
	if d <= 0 {
		return "window"
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

// SendAutoApprovedNotification sends an audit message for a request covered by an approval session.
func (c *Client) SendAutoApprovedNotification(req *models.ApprovalRequest, approver string, expiresAt time.Time) error {
	msgReq := SendMessageRequest{
		ChatID:    c.chatID,
		Text:      approvedMessage(req, approver, "Until "+tz.Clock(expiresAt)),
		ParseMode: "HTML",
	}
	if req.WriteWindowID != "" {
		msgReq.ReplyMarkup = revokeKeyboardWithLabel(req.WriteWindowID, "🛑 Revoke window")
	}
	_, err := c.sendMessage(msgReq)
	return err
}

// UpdateMessageApproved updates a message to show it was approved
func (c *Client) UpdateMessageApproved(messageID int, req *models.ApprovalRequest, approver string) error {
	return c.editMessage(messageID, approvedMessage(req, approver, "One use"), nil)
}

// UpdateMessageDenied updates a message to show it was denied
func (c *Client) UpdateMessageDenied(messageID int, req *models.ApprovalRequest, denier string) error {
	return c.editMessage(messageID, deniedMessage(req, denier), nil)
}

// UpdateApprovalRequest refreshes the original actionable request after renewal.
func (c *Client) UpdateApprovalRequest(messageID int, req *models.ApprovalRequest, ttls models.WindowTTLs) error {
	return c.editMessage(messageID, approvalMessage(req), approvalKeyboard(req, ttls))
}

// UpdateMessageApprovedReadWindow marks a read approved with a read window
// and keeps a revoke button on the message.
func (c *Client) UpdateMessageApprovedReadWindow(messageID int, req *models.ApprovalRequest, approver, windowID string, expiresAt time.Time) error {
	return c.editMessage(messageID, approvedReadWindowMessage(req, approver, expiresAt), revokeKeyboardWithLabel(windowID, "🛑 Revoke read window"))
}

// UpdateMessageApprovedWriteWindow marks a request approved with a write window
// and keeps a revoke button on the message.
func (c *Client) UpdateMessageApprovedWriteWindow(messageID int, req *models.ApprovalRequest, approver string, window writegrant.Window) error {
	return c.editMessage(messageID, approvedWriteWindowMessage(req, approver, window), revokeKeyboard(window.ID))
}

// UpdateMessageApprovedReadWriteWindow marks a request approved with both a read
// and a write window and keeps a single revoke button on the message.
func (c *Client) UpdateMessageApprovedReadWriteWindow(messageID int, req *models.ApprovalRequest, approver string, window writegrant.Window) error {
	return c.editMessage(messageID, approvedReadWriteWindowMessage(req, approver, window), revokeKeyboardWithLabel(window.ID, "🛑 Revoke R+W window"))
}

// SendWriteAutoApproved posts the audit message for a write covered by a
// write window or follow-up grant. Window-covered writes carry a revoke button.
func (c *Client) SendWriteAutoApproved(req *models.ApprovalRequest, match writegrant.Match) error {
	msgReq := SendMessageRequest{ChatID: c.chatID, Text: autoApprovedWriteMessage(req, match), ParseMode: "HTML"}
	if match.WindowID != "" {
		msgReq.ReplyMarkup = revokeKeyboard(match.WindowID)
	}
	_, err := c.sendMessage(msgReq)
	return err
}

// SendReminder replies to a pending write request shortly before it expires.
func (c *Client) SendReminder(req *models.ApprovalRequest) error {
	msgReq := SendMessageRequest{ChatID: c.chatID, Text: reminderMessage(req), ParseMode: "HTML"}
	if req.TelegramMsgID != 0 {
		msgReq.ReplyParameters = &ReplyParameters{MessageID: req.TelegramMsgID, AllowSendingWithoutReply: true}
	}
	_, err := c.sendMessage(msgReq)
	return err
}

// UpdateMessageExpired replaces an expired request's buttons with an outcome line.
func (c *Client) UpdateMessageExpired(messageID int, req *models.ApprovalRequest) error {
	return c.editMessage(messageID, expiredMessage(req), nil)
}

// SendWindowRevoked confirms that a write window was closed.
func (c *Client) SendWindowRevoked(window writegrant.Window, revoker string, dropped int) error {
	return c.sendText(windowRevokedMessage(window, revoker, dropped))
}

// SendReadWindowRevoked confirms that a read window was closed.
func (c *Client) SendReadWindowRevoked(windowID, revoker string) error {
	return c.sendText(readWindowRevokedMessage(windowID, revoker))
}

// SendReadWriteWindowRevoked confirms that a combined reads + writes window was closed.
func (c *Client) SendReadWriteWindowRevoked(window writegrant.Window, revoker string, dropped int) error {
	return c.sendText(readWriteWindowRevokedMessage(window, revoker, dropped))
}

func (c *Client) sendMessage(msgReq SendMessageRequest) (int, error) {
	if c.silent != nil && c.silent() {
		msgReq.DisableNotification = true
	}
	body, err := json.Marshal(msgReq)
	if err != nil {
		return 0, fmt.Errorf("marshaling request: %w", err)
	}
	resp, err := c.httpClient.Post(c.baseURL+"/sendMessage", "application/json", bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("sending message: %w", transportError(err))
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, fmt.Errorf("reading response: %w", err)
	}
	var apiResp APIResponse
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return 0, fmt.Errorf("parsing response: %w", err)
	}
	if !apiResp.OK {
		return 0, fmt.Errorf("telegram API error: %s", apiResp.Description)
	}
	var msg Message
	if err := json.Unmarshal(apiResp.Result, &msg); err != nil {
		return 0, fmt.Errorf("parsing message: %w", err)
	}
	return msg.MessageID, nil
}

// SendWriteBlocked sends an audit warning without approval buttons.
func (c *Client) SendWriteBlocked(req *models.ApprovalRequest, detail string) error {
	return c.sendText(blockedWriteMessage(req, detail))
}

func (c *Client) sendText(text string) error {
	_, err := c.sendMessage(SendMessageRequest{ChatID: c.chatID, Text: text, ParseMode: "HTML"})
	return err
}

// AnswerCallbackQuery answers a callback query (removes loading state from button)
func (c *Client) AnswerCallbackQuery(callbackID, text string) error {
	reqBody := map[string]interface{}{
		"callback_query_id": callbackID,
		"text":              text,
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	resp, err := c.httpClient.Post(c.baseURL+"/answerCallbackQuery", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("sending request: %w", transportError(err))
	}
	defer resp.Body.Close()

	return nil
}

// GetUpdates fetches new updates from Telegram using long polling
func (c *Client) GetUpdates(timeout int) ([]Update, error) {
	updates, err := c.fetchUpdates(c.lastUpdateID+1, timeout)
	if err != nil {
		return nil, err
	}
	// Track the last update ID so we don't process it again
	for _, u := range updates {
		if u.UpdateID > c.lastUpdateID {
			c.lastUpdateID = u.UpdateID
		}
	}
	return updates, nil
}

// fetchUpdates asks for updates from offset on. A negative offset returns
// only the newest update and makes Telegram forget everything before it.
func (c *Client) fetchUpdates(offset int64, timeout int) ([]Update, error) {
	url := fmt.Sprintf("%s/getUpdates?offset=%d&timeout=%d&allowed_updates=[\"callback_query\",\"message\"]",
		c.baseURL, offset, timeout)

	resp, err := c.poller().Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetching updates: %w", transportError(err))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	var apiResp APIResponse
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return nil, fmt.Errorf("parsing response: %w", err)
	}

	if !apiResp.OK {
		return nil, fmt.Errorf("telegram API error: %s", apiResp.Description)
	}

	var updates []Update
	if err := json.Unmarshal(apiResp.Result, &updates); err != nil {
		return nil, fmt.Errorf("parsing updates: %w", err)
	}
	return updates, nil
}

// poller returns the client used for long polling, which needs a longer
// timeout than ordinary calls. It is separate so polling never changes the
// client other goroutines send with.
func (c *Client) poller() *http.Client {
	if c.pollClient != nil {
		return c.pollClient
	}
	return c.httpClient
}

// DeleteWebhook removes any active webhook so getUpdates polling can work
func (c *Client) DeleteWebhook() error {
	resp, err := c.httpClient.Post(c.baseURL+"/deleteWebhook", "application/json", nil)
	if err != nil {
		return fmt.Errorf("deleting webhook: %w", transportError(err))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("reading response: %w", err)
	}

	var apiResp APIResponse
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return fmt.Errorf("parsing response: %w", err)
	}

	if !apiResp.OK {
		// Re-editing a message to identical text and buttons is a no-op, not a failure.
		if strings.Contains(apiResp.Description, "message is not modified") {
			return nil
		}
		return fmt.Errorf("telegram API error: %s", apiResp.Description)
	}

	return nil
}

// PollUpdates starts a long-polling loop. onCallback receives every button
// tap and onMessage every text message; the handlers decide who is allowed.
// Updates that queued up while the server was down are dropped first, so an
// old tap or command can never fire after a restart.
func (c *Client) PollUpdates(onCallback CallbackHandler, onMessage MessageHandler) {
	log := logger.New()

	// Delete any active webhook before starting long polling (retry with backoff)
	backoff := time.Second
	const maxBackoff = 30 * time.Second
	for {
		if err := c.DeleteWebhook(); err != nil {
			c.httpClient.CloseIdleConnections()
			c.recordHealth(err)
			log.Error("Failed to delete webhook, retrying", logger.F("error", err.Error(), "backoff", backoff.String()))
			time.Sleep(backoff)
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		c.recordHealth(nil)
		log.Info("Cleared Telegram webhook, starting long polling")
		break
	}
	backoff = time.Second
	for {
		dropped, err := c.DrainPending()
		if err != nil {
			c.poller().CloseIdleConnections()
			c.recordHealth(err)
			log.Error("Failed to drop queued Telegram updates, retrying", logger.F("error", err.Error(), "backoff", backoff.String()))
			time.Sleep(backoff)
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		c.recordHealth(nil)
		if dropped > 0 {
			log.Info("Dropped Telegram updates queued while the server was down", logger.F("count", dropped))
		}
		break
	}

	backoff = time.Second
	for {
		updates, err := c.GetUpdates(30)
		if err != nil {
			// If webhook was re-enabled externally, delete it again
			if strings.Contains(err.Error(), "webhook is active") {
				log.Info("Webhook detected, deleting before retry")
				_ = c.DeleteWebhook()
				time.Sleep(time.Second)
				continue
			}
			// Drop idle connections so hung sockets are never reused after a network stall.
			c.poller().CloseIdleConnections()
			c.httpClient.CloseIdleConnections()
			c.recordHealth(err)
			log.Error("Error polling Telegram updates", logger.F("error", err.Error(), "retry_in", backoff.String()))
			time.Sleep(backoff)
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		backoff = time.Second
		c.recordHealth(nil)
		for _, update := range updates {
			switch {
			case update.CallbackQuery != nil && onCallback != nil:
				onCallback(update.CallbackQuery)
			case update.Message != nil && onMessage != nil:
				onMessage(update.Message)
			}
		}
	}
}

// DrainPending drops every update Telegram is holding and returns how many
// it saw. Telegram keeps undelivered updates for up to 24 hours.
func (c *Client) DrainPending() (int, error) {
	updates, err := c.fetchUpdates(-1, 0)
	if err != nil {
		return 0, err
	}
	for _, u := range updates {
		if u.UpdateID > c.lastUpdateID {
			c.lastUpdateID = u.UpdateID
		}
	}
	return len(updates), nil
}

func (c *Client) editMessage(messageID int, text string, keyboard *InlineKeyboardMarkup) error {
	editReq := EditMessageTextRequest{
		ChatID:      c.chatID,
		MessageID:   messageID,
		Text:        text,
		ParseMode:   "HTML",
		ReplyMarkup: keyboard,
	}

	body, err := json.Marshal(editReq)
	if err != nil {
		return fmt.Errorf("marshaling request: %w", err)
	}

	resp, err := c.httpClient.Post(c.baseURL+"/editMessageText", "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("sending request: %w", transportError(err))
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("reading response: %w", err)
	}

	var apiResp APIResponse
	if err := json.Unmarshal(respBody, &apiResp); err != nil {
		return fmt.Errorf("parsing response: %w", err)
	}

	if !apiResp.OK {
		// Re-editing a message to identical text and buttons is a no-op, not a failure.
		if strings.Contains(apiResp.Description, "message is not modified") {
			return nil
		}
		return fmt.Errorf("telegram API error: %s", apiResp.Description)
	}

	return nil
}

// transportError drops the request URL from net/http errors. Bot API URLs
// embed the bot token, so a raw *url.Error would leak it into server logs.
func transportError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return fmt.Errorf("%s Telegram Bot API: %w", urlErr.Op, urlErr.Err)
	}
	return err
}

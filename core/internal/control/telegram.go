package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

type telegramState struct {
	Token         string                   `json:"token"`
	Username      string                   `json:"username"`
	Revision      string                   `json:"revision"`
	Chat          int64                    `json:"chat,omitempty"`
	Code          string                   `json:"code,omitempty"`
	CodeExpires   time.Time                `json:"code_expires,omitempty"`
	Offset        int64                    `json:"offset,omitempty"`
	Alerts        map[string]telegramAlert `json:"alerts,omitempty"`
	Recovered     []telegramIncident       `json:"recovered,omitempty"`
	Reviewed      map[int64][]string       `json:"reviewed,omitempty"`
	Error         string                   `json:"error,omitempty"`
	BackupEnabled bool                     `json:"backup_enabled,omitempty"`
	BackupDue     time.Time                `json:"backup_due,omitempty"`
	BackupLast    time.Time                `json:"backup_last,omitempty"`
	BackupError   string                   `json:"backup_error,omitempty"`
}

type telegramSettingsView struct {
	Configured    bool      `json:"configured"`
	Username      string    `json:"username,omitempty"`
	Paired        bool      `json:"paired"`
	Code          string    `json:"code,omitempty"`
	CodeExpires   time.Time `json:"code_expires,omitempty"`
	Error         string    `json:"error,omitempty"`
	BackupEnabled bool      `json:"backup_enabled"`
	BackupDue     time.Time `json:"backup_due,omitempty"`
	BackupLast    time.Time `json:"backup_last,omitempty"`
	BackupError   string    `json:"backup_error,omitempty"`
}

func telegramView(state *telegramState) telegramSettingsView {
	if state == nil {
		return telegramSettingsView{}
	}
	view := telegramSettingsView{Configured: true, Username: state.Username, Paired: state.Chat != 0, Error: state.Error}
	view.BackupEnabled, view.BackupDue, view.BackupLast, view.BackupError = state.BackupEnabled, state.BackupDue, state.BackupLast, state.BackupError
	if state.Chat == 0 && state.CodeExpires.After(time.Now()) {
		view.Code, view.CodeExpires = state.Code, state.CodeExpires
	}
	return view
}

var telegramTokenPattern = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{20,100}$`)
var telegramUsernamePattern = regexp.MustCompile(`^[A-Za-z0-9_]{5,32}$`)

type telegramAPI struct{ client *http.Client }

var telegramService = telegramAPI{client: &http.Client{
	Timeout:       12 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}}

type telegramAPIError struct {
	code, retry  int
	staleEdit    bool
	cannotDelete bool
}

func (e *telegramAPIError) Error() string {
	switch e.code {
	case 401, 404:
		return "Telegram rejected the bot token"
	case 403:
		return "Telegram denied message delivery; check whether the bot is blocked"
	case 409:
		return "Another poller or a webhook is using this Telegram bot"
	case 429:
		return "Telegram is limiting bot requests; delivery will be retried"
	default:
		return "Telegram Bot API is unavailable or returned an invalid response"
	}
}

func (a telegramAPI) call(ctx context.Context, token, method string, payload any, result any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return a.request(ctx, token, method, "application/json", bytes.NewReader(data), int64(len(data)), result)
}

func (a telegramAPI) request(ctx context.Context, token, method, contentType string, body io.Reader, size int64, result any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.telegram.org/bot"+token+"/"+method, body)
	if err != nil {
		return &telegramAPIError{}
	}
	r.Header.Set("Content-Type", contentType)
	r.ContentLength = size
	res, err := a.client.Do(r)
	if err != nil {
		// Transport errors can contain the URL and therefore the bot token.
		return &telegramAPIError{}
	}
	defer res.Body.Close()
	var envelope struct {
		OK          bool            `json:"ok"`
		ErrorCode   int             `json:"error_code"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
		Parameters  struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 512<<10)).Decode(&envelope)
	if err != nil || res.StatusCode != http.StatusOK || !envelope.OK {
		code := envelope.ErrorCode
		if code == 0 {
			code = res.StatusCode
		}
		failure := &telegramAPIError{code: code, retry: envelope.Parameters.RetryAfter}
		if method == "editMessageText" && code == http.StatusBadRequest {
			switch {
			case strings.HasPrefix(envelope.Description, "Bad Request: message is not modified"):
				return nil
			case strings.HasPrefix(envelope.Description, "Bad Request: message to edit not found"),
				strings.HasPrefix(envelope.Description, "Bad Request: message can't be edited"):
				failure.staleEdit = true
			}
		}
		if method == "deleteMessage" && code == http.StatusBadRequest {
			switch {
			case strings.HasPrefix(envelope.Description, "Bad Request: message to delete not found"):
				return nil
			case strings.HasPrefix(envelope.Description, "Bad Request: message can't be deleted"):
				failure.cannotDelete = true
			}
		}
		return failure
	}
	if result != nil && json.Unmarshal(envelope.Result, result) != nil {
		return &telegramAPIError{}
	}
	return nil
}

func telegramHeadingEntities(text string, headings []string) []map[string]any {
	var entities []map[string]any
	offset := 0
	for i, line := range strings.Split(text, "\n") {
		length := len(utf16.Encode([]rune(line)))
		if length > 0 && (i == 0 || slices.Contains(headings, line)) {
			entities = append(entities, map[string]any{"type": "bold", "offset": offset, "length": length})
		}
		offset += length + 1
	}
	return entities
}

func (a telegramAPI) showPage(ctx context.Context, token string, chat, message int64, page telegramPage) error {
	text := boundedDiagnostic(page.Text, telegramTextLimit)
	payload := map[string]any{
		"chat_id": chat, "text": text,
		"entities":             telegramHeadingEntities(text, page.Headings),
		"link_preview_options": map[string]bool{"is_disabled": true},
	}
	if len(page.Buttons) != 0 {
		payload["reply_markup"] = telegramKeyboard{Rows: page.Buttons}
	}
	if message > 0 {
		payload["message_id"] = message
		return a.call(ctx, token, "editMessageText", payload, nil)
	}
	payload["protect_content"] = true
	return a.call(ctx, token, "sendMessage", payload, nil)
}

func (c *Controller) telegramSettings(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	respond(w, telegramView(c.telegram))
}

func (c *Controller) saveTelegram(next *telegramState) error {
	old := c.telegram
	c.telegram = next
	if err := c.saveJobs(); err != nil {
		c.telegram = old
		return err
	}
	return nil
}

func telegramPairing(token, username string, offset int64) *telegramState {
	var random [24]byte
	_, _ = rand.Read(random[:])
	return &telegramState{Token: token, Username: username, Offset: offset,
		Code: hex.EncodeToString(random[:12]), Revision: hex.EncodeToString(random[12:]), CodeExpires: time.Now().UTC().Add(10 * time.Minute)}
}

func (c *Controller) configureTelegram(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Token = strings.TrimSpace(req.Token)
	if !telegramTokenPattern.MatchString(req.Token) {
		http.Error(w, "Enter a valid Telegram bot token", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	var bot struct {
		IsBot    bool   `json:"is_bot"`
		Username string `json:"username"`
	}
	if err := telegramService.call(ctx, req.Token, "getMe", struct{}{}, &bot); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if !bot.IsBot || !telegramUsernamePattern.MatchString(bot.Username) {
		http.Error(w, "Telegram did not return a usable bot username", http.StatusBadGateway)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.telegram != nil && c.telegram.Token == req.Token {
		respond(w, telegramView(c.telegram))
		return
	}
	c.writeTelegramSettings(w, telegramPairing(req.Token, bot.Username, 0))
}

func (c *Controller) resetTelegramPair(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.telegram == nil {
		http.Error(w, "Connect a Telegram bot first", http.StatusConflict)
		return
	}
	c.writeTelegramSettings(w, telegramPairing(c.telegram.Token, c.telegram.Username, c.telegram.Offset))
}

func (c *Controller) removeTelegram(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeTelegramSettings(w, nil)
}

func (c *Controller) writeTelegramSettings(w http.ResponseWriter, next *telegramState) {
	if err := c.saveTelegram(next); err != nil {
		http.Error(w, "Could not save Telegram settings", http.StatusInternalServerError)
		return
	}
	respond(w, telegramView(next))
}

// visit serializes state changes with the Controller. Network calls to
// Telegram run outside the Controller lock and PostgreSQL transactions.
type telegramVisit func(context.Context, bool, func(*Controller) bool) error

func (c *Controller) RunTelegram(ctx context.Context) {
	runTelegram(ctx, telegramService, func(_ context.Context, write bool, visit func(*Controller) bool) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		old := c.telegram
		if visit(c) && write {
			if err := c.saveJobs(); err != nil {
				c.telegram = old
				return err
			}
		}
		return nil
	})
}

func (s *SharedController) RunTelegram(ctx context.Context) {
	for ctx.Err() == nil {
		s.runTelegramLeader(ctx)
		if !waitTelegram(ctx, 5*time.Second) {
			return
		}
	}
}

func (s *SharedController) runTelegramLeader(ctx context.Context) {
	acquire, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := s.pool.Acquire(acquire)
	if err != nil {
		return
	}
	closeConnection := func() {
		closing, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Hijack().Close(closing)
	}
	var locked bool
	err = conn.QueryRow(acquire, "SELECT pg_try_advisory_lock(hashtextextended($1, 0))", s.cluster+"/telegram").Scan(&locked)
	if err != nil {
		closeConnection()
		return
	}
	if !locked {
		conn.Release()
		return
	}
	defer closeConnection()
	leader, stop := context.WithCancel(ctx)
	defer stop()
	runTelegram(leader, telegramService, func(ctx context.Context, write bool, visit func(*Controller) bool) error {
		ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		if err := conn.Conn().Ping(ctx); err != nil {
			stop()
			return err
		}
		return s.withController(ctx, write, visit)
	})
}

type telegramUpdate struct {
	ID       int64             `json:"update_id"`
	Message  *telegramMessage  `json:"message"`
	Callback *telegramCallback `json:"callback_query"`
}

type telegramMessage struct {
	ID     int64             `json:"message_id"`
	Date   int64             `json:"date"`
	Text   string            `json:"text"`
	Markup *telegramKeyboard `json:"reply_markup"`
	Chat   struct {
		ID   int64  `json:"id"`
		Type string `json:"type"`
	} `json:"chat"`
}

type telegramCallback struct {
	ID   string `json:"id"`
	Data string `json:"data"`
	From struct {
		ID int64 `json:"id"`
	} `json:"from"`
	Message *telegramMessage `json:"message"`
}

func (m *telegramMessage) links(state *telegramState) bool {
	if m == nil || m.Chat.Type != "private" || m.Chat.ID <= 0 ||
		state.Chat != 0 || state.Code == "" || !state.CodeExpires.After(time.Now()) {
		return false
	}
	parts := strings.Fields(m.Text)
	return len(parts) == 2 && strings.TrimSuffix(parts[0], "@"+state.Username) == "/link" &&
		subtle.ConstantTimeCompare([]byte(parts[1]), []byte(state.Code)) == 1
}

func waitTelegram(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func runTelegram(ctx context.Context, api telegramAPI, visit telegramVisit) {
	started := time.Now()
	for ctx.Err() == nil {
		delay := telegramCycle(ctx, api, visit, started)
		if !waitTelegram(ctx, delay) {
			return
		}
	}
}

func telegramCycle(ctx context.Context, api telegramAPI, visit telegramVisit, started time.Time) time.Duration {
	var state *telegramState
	if err := visit(ctx, false, func(c *Controller) bool {
		state = c.telegram
		return false
	}); err != nil || state == nil {
		return 5 * time.Second
	}
	next := *state
	var updates []telegramUpdate
	deliveryErr := api.call(ctx, state.Token, "getUpdates", map[string]any{
		"offset": state.Offset, "limit": 12, "timeout": 8, "allowed_updates": []string{"message", "callback_query"},
	}, &updates)
	var monitor telegramMonitor
	var backup panelBackupDocument
	defer func() { clear(backup.State) }()
	var backupErr error
	backupDue := state.Chat != 0 && state.BackupEnabled && !state.BackupDue.After(time.Now())
	backupSlot := false
	if deliveryErr == nil && backupDue {
		select {
		case panelBackupWork <- struct{}{}:
			backupSlot = true
			defer func() { <-panelBackupWork }()
		default:
		}
	}
	if deliveryErr == nil {
		current := false
		linking := state.Chat == 0 && slices.ContainsFunc(updates, func(update telegramUpdate) bool {
			return update.ID >= state.Offset && update.ID > 0 && update.Message.links(state)
		})
		// A pairing reset or bot removal may have happened during long polling.
		if err := visit(ctx, false, func(c *Controller) bool {
			current = c.telegram != nil && c.telegram.Revision == state.Revision
			if current && (state.Chat != 0 || linking) {
				monitor = c.telegramMonitoring(time.Now(), started)
				if backupSlot {
					backup, _, backupErr = c.backupSnapshotLocked()
				}
			}
			return false
		}); err != nil || !current {
			return time.Second
		}
		if next.Chat != 0 {
			next.observeTelegramIssues(monitor)
		}
		deliveryErr = telegramHandleUpdates(ctx, api, &next, monitor, updates)
	}
	if deliveryErr == nil && next.Chat != 0 && next.Chat == state.Chat {
		now := monitor.observedAt
		if page, incidents := monitor.notifications(&next, now); len(incidents) != 0 {
			deliveryErr = api.showPage(ctx, next.Token, next.Chat, 0, page)
			if deliveryErr == nil {
				next.recordTelegramDelivery(incidents, now)
			}
		}
	}
	if backupSlot && deliveryErr == nil {
		if backupErr == nil {
			current := false
			if err := visit(ctx, false, func(c *Controller) bool {
				current = c.telegram != nil && c.telegram.Revision == state.Revision && c.telegram.BackupEnabled
				return false
			}); err != nil || !current {
				return time.Second
			}
			backupErr = api.deliverBackup(ctx, next.Token, next.Chat, backup)
		}
		now := time.Now().UTC()
		if backupErr != nil {
			next.BackupError, next.BackupDue = backupErr.Error(), now.Add(15*time.Minute)
		} else {
			next.BackupError, next.BackupLast, next.BackupDue = "", now, now.Add(24*time.Hour)
		}
	}
	next.Error = ""
	if deliveryErr != nil {
		next.Error = deliveryErr.Error()
	}
	if next.Offset != state.Offset || next.Chat != state.Chat || next.Error != state.Error ||
		next.BackupDue != state.BackupDue || !maps.Equal(next.Alerts, state.Alerts) || !slices.Equal(next.Recovered, state.Recovered) {
		if err := visit(ctx, true, func(c *Controller) bool {
			if c.telegram == nil || c.telegram.Revision != state.Revision {
				return false
			}
			c.telegram = &next
			return true
		}); err != nil {
			return 5 * time.Second
		}
	}
	if deliveryErr != nil {
		var apiErr *telegramAPIError
		if errors.As(deliveryErr, &apiErr) && apiErr.retry > 0 {
			return time.Duration(min(apiErr.retry, 300)) * time.Second
		}
		return 10 * time.Second
	}
	return time.Second
}

func telegramHandleUpdates(ctx context.Context, api telegramAPI, state *telegramState, monitor telegramMonitor, updates []telegramUpdate) error {
	for _, update := range updates {
		if update.ID < state.Offset || update.ID <= 0 {
			continue
		}
		if update.Callback != nil {
			// A late or invalid edit must not leave the callback at the head of the queue.
			state.Offset = update.ID + 1
			if err := api.handleCallback(ctx, state, monitor, *update.Callback); err != nil {
				return err
			}
			continue
		}
		message := update.Message
		if message != nil && message.Chat.Type == "private" && message.Chat.ID > 0 {
			parts := strings.Fields(message.Text)
			if len(parts) != 0 {
				command := strings.TrimSuffix(parts[0], "@"+state.Username)
				if command == "/link" && message.links(state) {
					page := monitor.dashboard("overview", state)
					page.Text = "WildPaqet linked.\n\n" + page.Text
					if err := api.showPage(ctx, state.Token, message.Chat.ID, 0, page); err != nil {
						return err
					}
					state.Chat, state.Code, state.CodeExpires = message.Chat.ID, "", time.Time{}
					state.Offset = update.ID + 1
					return nil
				} else if state.Chat == message.Chat.ID {
					var screen string
					switch command {
					case "/start", "/menu", "/status", "/help":
						screen = "overview"
					case "/incidents":
						screen = "incidents"
					case "/servers":
						screen = "servers"
					case "/tunnels":
						screen = "tunnels"
					}
					if screen != "" {
						if err := api.showPage(ctx, state.Token, message.Chat.ID, 0, monitor.dashboard(screen, state)); err != nil {
							return err
						}
					}
				}
			}
		}
		state.Offset = update.ID + 1
	}
	return nil
}

func (s *telegramState) observeTelegramIssues(monitor telegramMonitor) {
	var recovered []telegramIncident
	for key, old := range s.Alerts {
		start := old.StartedAt
		if start.IsZero() {
			start = old.SentAt
		}
		currentStart := monitor.starts[key]
		_, stillOpen := monitor.issues[key]
		reopened := !start.IsZero() && currentStart.After(start)
		if stillOpen && !reopened {
			continue
		}
		end := monitor.observedAt
		if recorded := monitor.ends[key]; recorded.After(start) && !recorded.After(end) &&
			(!reopened || !recorded.After(currentStart)) {
			end = recorded
		} else if reopened {
			end = currentStart
		}
		if start.IsZero() {
			start = end
		}
		recovered = append(recovered, telegramIncident{
			Key: key, Text: old.Text, StartedAt: start.UTC(), ResolvedAt: end.UTC(), Pending: true,
		})
	}
	if len(recovered) > 0 {
		slices.SortFunc(recovered, func(a, b telegramIncident) int {
			if order := a.ResolvedAt.Compare(b.ResolvedAt); order != 0 {
				return order
			}
			return strings.Compare(a.Key, b.Key)
		})
		s.Alerts = maps.Clone(s.Alerts)
		s.Recovered = append(slices.Clone(s.Recovered), recovered...)
		for _, incident := range recovered {
			delete(s.Alerts, incident.Key)
		}
	}
	cloned := len(recovered) > 0
	for key, issue := range monitor.issues {
		old := s.Alerts[key]
		observed := old
		if observed.StartedAt.IsZero() {
			observed.StartedAt = monitor.incident(key, issue, old, monitor.observedAt).StartedAt
		}
		if old.Text != issue {
			if !old.SentAt.IsZero() && old.NotifiedText == "" {
				observed.NotifiedText = old.Text
			}
			observed.Text = issue
			if observed.NotifiedText == issue {
				observed.NotifiedText = ""
			}
		}
		if observed == old {
			continue
		}
		if !cloned {
			previous := s.Alerts
			s.Alerts = make(map[string]telegramAlert, max(len(previous), len(monitor.issues)))
			maps.Copy(s.Alerts, previous)
			cloned = true
		}
		s.Alerts[key] = observed
	}
}

func (s *telegramState) recordTelegramDelivery(incidents []telegramIncident, now time.Time) {
	s.Alerts = maps.Clone(s.Alerts)
	s.Recovered = slices.Clone(s.Recovered)
	for _, incident := range incidents {
		if incident.ResolvedAt.IsZero() {
			s.Alerts[incident.Key] = telegramAlert{Text: incident.Text, StartedAt: incident.StartedAt, SentAt: now.UTC()}
		} else {
			for i, recovered := range s.Recovered {
				if recovered.Pending && recovered.Key == incident.Key && recovered.StartedAt.Equal(incident.StartedAt) {
					s.Recovered[i].Pending = false
					break
				}
			}
		}
	}
	delivered := 0
	for _, incident := range s.Recovered {
		if !incident.Pending {
			delivered++
		}
	}
	s.Recovered = slices.DeleteFunc(s.Recovered, func(incident telegramIncident) bool {
		if incident.Pending || delivered <= telegramRecoveryLimit {
			return false
		}
		delivered--
		return true
	})
}

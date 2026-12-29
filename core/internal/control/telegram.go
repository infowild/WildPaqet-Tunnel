package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"time"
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

type telegramAPIError struct{ code, retry int }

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
		OK         bool            `json:"ok"`
		ErrorCode  int             `json:"error_code"`
		Result     json.RawMessage `json:"result"`
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 512<<10)).Decode(&envelope)
	if err != nil || res.StatusCode != http.StatusOK || !envelope.OK {
		code := envelope.ErrorCode
		if code == 0 {
			code = res.StatusCode
		}
		return &telegramAPIError{code: code, retry: envelope.Parameters.RetryAfter}
	}
	if result != nil && json.Unmarshal(envelope.Result, result) != nil {
		return &telegramAPIError{}
	}
	return nil
}

func (a telegramAPI) send(ctx context.Context, token string, chat int64, text string) error {
	return a.call(ctx, token, "sendMessage", map[string]any{
		"chat_id": chat, "text": boundedDiagnostic(text, 3800), "protect_content": true,
		"link_preview_options": map[string]bool{"is_disabled": true},
	}, nil)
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
	ID      int64 `json:"update_id"`
	Message *struct {
		Text string `json:"text"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
	} `json:"message"`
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
		"offset": state.Offset, "limit": 12, "timeout": 8, "allowed_updates": []string{"message"},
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
		// A pairing reset or bot removal may have happened during long polling.
		if err := visit(ctx, false, func(c *Controller) bool {
			current = c.telegram != nil && c.telegram.Revision == state.Revision
			if current && state.Chat != 0 {
				monitor = c.telegramMonitoring(time.Now(), started)
				if backupSlot {
					backup, _, backupErr = c.backupSnapshotLocked()
				}
			}
			return false
		}); err != nil || !current {
			return time.Second
		}
		deliveryErr = telegramHandleUpdates(ctx, api, &next, monitor, updates)
	}
	if deliveryErr == nil && next.Chat != 0 && next.Chat == state.Chat {
		var changes map[string]telegramAlert
		if text, changed := monitor.notifications(next.Alerts, time.Now()); text != "" {
			changes = changed
			deliveryErr = api.send(ctx, next.Token, next.Chat, text)
		}
		if deliveryErr == nil && changes != nil {
			next.Alerts = maps.Clone(next.Alerts)
			if next.Alerts == nil {
				next.Alerts = make(map[string]telegramAlert)
			}
			for key, alert := range changes {
				if alert.Text == "" {
					delete(next.Alerts, key)
				} else {
					next.Alerts[key] = alert
				}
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
		next.BackupDue != state.BackupDue || !maps.Equal(next.Alerts, state.Alerts) {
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
		message := update.Message
		if message != nil && message.Chat.Type == "private" && message.Chat.ID > 0 {
			parts := strings.Fields(message.Text)
			if len(parts) != 0 {
				command := strings.TrimSuffix(parts[0], "@"+state.Username)
				if command == "/link" && state.Chat == 0 && len(parts) == 2 && state.Code != "" && state.CodeExpires.After(time.Now()) &&
					subtle.ConstantTimeCompare([]byte(parts[1]), []byte(state.Code)) == 1 {
					if err := api.send(ctx, state.Token, message.Chat.ID, "WildPaqet linked. Use /status or /incidents to monitor the network."); err != nil {
						return err
					}
					state.Chat, state.Code, state.CodeExpires = message.Chat.ID, "", time.Time{}
					state.Offset = update.ID + 1
					return nil
				} else if state.Chat == message.Chat.ID {
					var text string
					switch command {
					case "/status":
						text = monitor.status()
					case "/incidents":
						text = monitor.incidentText()
					case "/servers":
						text = telegramList("WildPaqet servers", monitor.servers)
					case "/tunnels":
						text = telegramList("WildPaqet tunnels", monitor.paths)
					case "/start", "/help":
						text = "WildPaqet monitoring\n/status — network overview\n/servers — Agent connectivity\n/tunnels — tunnel states\n/incidents — open incidents and observed causes"
					}
					if text != "" {
						if err := api.send(ctx, state.Token, message.Chat.ID, text); err != nil {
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

func telegramStatusLine(online, nodes, active, tunnels, routes int) string {
	return fmt.Sprintf("WildPaqet monitoring\nServers online: %d/%d\nActive tunnels on online Agents: %d/%d\nReported public listeners: %d", online, nodes, active, tunnels, routes)
}

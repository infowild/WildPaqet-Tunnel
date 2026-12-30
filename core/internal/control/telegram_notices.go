package control

import (
	"context"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"time"
)

const (
	telegramAlertHeading  = "WildPaqet alerts"
	telegramNoticeAction  = "wp:notice:"
	telegramReviewAction  = "wp:review:"
	telegramNoticePreview = 510
	telegramReviewLimit   = 256
)

type telegramNotice struct {
	ID   string
	Text string
}

func telegramNoticePage(notices []telegramNotice) telegramPage {
	page := telegramPage{Text: telegramAlertHeading}
	for _, notice := range notices {
		page.Text += "\n\n" + boundedDiagnostic(strings.TrimSpace(notice.Text), telegramNoticePreview)
		title, _, _ := strings.Cut(notice.Text, "\n")
		_, label, _ := strings.Cut(title, " · ")
		page.Buttons = append(page.Buttons, []telegramButton{
			{Text: "Details · " + boundedDiagnostic(label, 64), Data: telegramNoticeAction + notice.ID},
		})
	}
	return page
}

// The first sections and keyboard rows describe the same notices. The optional
// detail below them leaves the batch readable from the Telegram message itself.
func telegramMessageNotices(message *telegramMessage) ([]telegramNotice, string) {
	if message.Markup == nil {
		return nil, ""
	}
	parts := strings.SplitN(message.Text, "\n\n", telegramAlertsPerMessage+2)
	if parts[0] != telegramAlertHeading {
		return nil, ""
	}
	var notices []telegramNotice
	var selected string
	for i, row := range message.Markup.Rows {
		if len(row) == 2 && i == len(message.Markup.Rows)-1 && row[1].Data == "wp:alerts" {
			if id, ok := strings.CutPrefix(row[0].Data, telegramReviewAction); ok {
				selected = id
			}
			break
		}
		if len(row) != 1 || i >= telegramAlertsPerMessage || i+1 >= len(parts) {
			return nil, ""
		}
		id, ok := strings.CutPrefix(row[0].Data, telegramNoticeAction)
		if !ok {
			// RC2 notification messages used the same action as dashboard details.
			id, ok = strings.CutPrefix(row[0].Data, "wp:detail:")
		}
		if !ok || len(id) != 24 {
			return nil, ""
		}
		if _, err := hex.DecodeString(id); err != nil {
			return nil, ""
		}
		notices = append(notices, telegramNotice{ID: id, Text: parts[i+1]})
	}
	return notices, selected
}

func (a telegramAPI) handleNotice(ctx context.Context, state *telegramState, monitor telegramMonitor, message *telegramMessage, action string) (bool, string, error) {
	notices, selected := telegramMessageNotices(message)
	if len(notices) == 0 {
		return false, "", nil
	}
	// Duplicate taps can arrive with a copy of the message from before the
	// edit. Keep acknowledged entries out of all later renders of that batch.
	reviewed := state.Reviewed[message.ID]
	notices = slices.DeleteFunc(notices, func(n telegramNotice) bool { return slices.Contains(reviewed, n.ID) })
	if len(notices) == 0 {
		return true, "These alerts have already been reviewed.", nil
	}
	if action == "alerts" {
		return true, "", a.showPage(ctx, state.Token, state.Chat, message.ID, telegramNoticePage(notices))
	}
	kind, id, _ := strings.Cut(action, ":")
	index := slices.IndexFunc(notices, func(n telegramNotice) bool { return n.ID == id })
	if index < 0 {
		return true, "This alert is no longer in the message.", nil
	}
	switch kind {
	case "notice", "detail":
		page := telegramNoticePage(notices)
		detail := "Recorded alert\n" + notices[index].Text
		if incident, found := monitor.findIncident(id, state); found {
			view := monitor.incidentDetail(incident)
			detail = view.Text
			page.Headings = append([]string{"WildPaqet · Incident details"}, view.Headings...)
		}
		page.Text += "\n\n" + boundedDiagnostic(detail, 1000)
		page.Buttons = append(page.Buttons, []telegramButton{
			{Text: "Mark as reviewed", Data: telegramReviewAction + id},
			{Text: "Back to alerts", Data: "wp:alerts"},
		})
		return true, "", a.showPage(ctx, state.Token, state.Chat, message.ID, page)
	case "review":
		if selected != id {
			return true, "Open the alert details first.", nil
		}
		remaining := slices.Delete(notices, index, index+1)
		if err := a.dismissNotice(ctx, state, monitor.observedAt, message, remaining); err != nil {
			return true, "Could not dismiss this alert. Try again.", err
		}
		state.rememberTelegramReview(message.ID, id)
		return true, "Marked as reviewed.", nil
	default:
		return true, "", nil
	}
}

func (a telegramAPI) dismissNotice(ctx context.Context, state *telegramState, now time.Time, message *telegramMessage, remaining []telegramNotice) error {
	if len(remaining) != 0 {
		return a.showPage(ctx, state.Token, state.Chat, message.ID, telegramNoticePage(remaining))
	}
	if now.Sub(time.Unix(message.Date, 0)) < 48*time.Hour {
		err := a.call(ctx, state.Token, "deleteMessage", map[string]any{"chat_id": state.Chat, "message_id": message.ID}, nil)
		if failure, ok := err.(*telegramAPIError); !ok || !failure.cannotDelete {
			return err
		}
	}
	// Telegram only allows deletion of recent messages. Clear the alert
	// content on older messages and keep a link to the incident history.
	return a.showPage(ctx, state.Token, state.Chat, message.ID, telegramPage{
		Text:    "WildPaqet · Reviewed",
		Buttons: [][]telegramButton{{{Text: "Incidents", Data: "wp:incidents"}}},
	})
}

func (s *telegramState) rememberTelegramReview(message int64, id string) {
	reviewed := make(map[int64][]string, len(s.Reviewed)+1)
	maps.Copy(reviewed, s.Reviewed)
	reviewed[message] = append(slices.Clone(reviewed[message]), id)
	if len(reviewed) > telegramReviewLimit {
		oldest := message
		for id := range reviewed {
			oldest = min(oldest, id)
		}
		delete(reviewed, oldest)
	}
	s.Reviewed = reviewed
}

package control

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

const telegramPageSize = 5

type telegramPage struct {
	Text     string
	Headings []string
	Buttons  [][]telegramButton
}

type telegramButton struct {
	Text string `json:"text"`
	Data string `json:"callback_data"`
}

type telegramKeyboard struct {
	Rows [][]telegramButton `json:"inline_keyboard"`
}

func telegramTime(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func (i telegramIncident) duration(now time.Time) string {
	if !i.ResolvedAt.IsZero() {
		now = i.ResolvedAt
	}
	return max(0, now.Sub(i.StartedAt)).Truncate(time.Second).String()
}

func telegramNavigation(action string) [][]telegramButton {
	return [][]telegramButton{
		{{Text: "Overview", Data: "wp:overview"}, {Text: "Servers", Data: "wp:servers"}},
		{{Text: "Tunnels", Data: "wp:tunnels"}, {Text: "Incidents", Data: "wp:incidents"}},
		{{Text: "Refresh", Data: action}},
	}
}

func (m telegramMonitor) dashboard(action string, state *telegramState) telegramPage {
	screen, value, _ := strings.Cut(action, ":")
	var page telegramPage
	switch screen {
	case "overview":
		if value != "" {
			return page
		}
		page = telegramPage{
			Text: fmt.Sprintf("WildPaqet · Overview\nController online\n\nFleet health\nServers online: %d/%d · %d offline\nTunnels: %d active · %d affected · %d total\n\nTraffic and incidents\nPublic listeners: %d\nListeners on standby: %d\nOpen issues: %d",
				m.online, m.nodes, m.nodes-m.online, m.active, m.disrupted, m.tunnels, m.routes, m.standbyActive, len(m.issues)),
			Headings: []string{"Fleet health", "Traffic and incidents"},
			Buttons:  telegramNavigation("wp:overview"),
		}
	case "servers":
		page = telegramListPage(screen, value, "Servers", "No servers are registered.", m.servers, nil)
	case "tunnels":
		page = telegramListPage(screen, value, "Tunnels", "No managed tunnels are configured.", m.paths, nil)
		if page.Text != "" {
			page.Buttons = append([][]telegramButton{{{Text: "Service ports", Data: "wp:ports"}}}, page.Buttons...)
		}
	case "ports":
		page = telegramListPage(screen, value, "Service ports", "No multi-port services are configured.", m.ports, nil)
	case "incidents", "detail":
		page = m.incidentPage(screen, value, state)
	}
	if page.Text != "" {
		page.Text += "\n\nUpdated " + telegramTime(m.observedAt)
	}
	return page
}

func telegramListPage(screen, value, heading, empty string, lines []string, actions []telegramButton) telegramPage {
	pageNumber := 0
	if value != "" {
		number, err := strconv.Atoi(value)
		if err != nil || number < 0 {
			return telegramPage{}
		}
		pageNumber = number
	}
	last := max(0, (len(lines)-1)/telegramPageSize)
	pageNumber = min(pageNumber, last)
	first := pageNumber * telegramPageSize
	end := min(first+telegramPageSize, len(lines))
	action := "wp:" + screen + ":" + strconv.Itoa(pageNumber)
	page := telegramPage{Text: "WildPaqet · " + heading}
	if len(lines) == 0 {
		page.Text += "\n\n" + empty
	} else {
		page.Text += fmt.Sprintf("\nPage %d/%d · %d records", pageNumber+1, last+1, len(lines))
	}
	for i := first; i < end; i++ {
		page.Text += "\n\n" + boundedDiagnostic(lines[i], 650)
		if len(actions) != 0 {
			page.Buttons = append(page.Buttons, []telegramButton{actions[i]})
		}
	}
	var pages []telegramButton
	if pageNumber > 0 {
		pages = append(pages, telegramButton{Text: "‹ Previous", Data: "wp:" + screen + ":" + strconv.Itoa(pageNumber-1)})
	}
	if pageNumber < last {
		pages = append(pages, telegramButton{Text: "Next ›", Data: "wp:" + screen + ":" + strconv.Itoa(pageNumber+1)})
	}
	if len(pages) != 0 {
		page.Buttons = append(page.Buttons, pages)
	}
	page.Buttons = append(page.Buttons, telegramNavigation(action)...)
	return page
}

func (m telegramMonitor) incidentPage(screen, value string, state *telegramState) telegramPage {
	if screen == "detail" {
		if incident, found := m.findIncident(value, state); found {
			return m.incidentDetail(incident)
		}
		return telegramPage{Text: "WildPaqet · Incident unavailable\n\nOpen Incidents to view current and recent records.",
			Buttons: telegramNavigation("wp:incidents")}
	}
	incidents := make([]telegramIncident, 0, len(m.issues)+len(state.Recovered))
	for key, issue := range m.issues {
		incidents = append(incidents, m.incident(key, issue, state.Alerts[key], m.observedAt))
	}
	slices.SortFunc(incidents, func(a, b telegramIncident) int {
		if order := b.StartedAt.Compare(a.StartedAt); order != 0 {
			return order
		}
		return strings.Compare(a.Key, b.Key)
	})
	for i := len(state.Recovered) - 1; i >= 0; i-- {
		incidents = append(incidents, state.Recovered[i])
	}
	lines := make([]string, 0, len(incidents))
	actions := make([]telegramButton, 0, len(incidents))
	for _, incident := range incidents {
		label, cause, _ := strings.Cut(incident.Text, "\n")
		status := "Open"
		if !incident.ResolvedAt.IsZero() {
			status = "Recovered"
		}
		lines = append(lines, fmt.Sprintf("%s · %s\nStarted %s · %s\n%s", label, status,
			telegramTime(incident.StartedAt), incident.duration(m.observedAt), boundedDiagnostic(cause, 180)))
		actions = append(actions, telegramButton{Text: "Details · " + boundedDiagnostic(label, 64), Data: "wp:detail:" + incident.id()})
	}
	return telegramListPage(screen, value, fmt.Sprintf("Incidents · %d open", len(m.issues)), "No open or recently recovered incidents.", lines, actions)
}

func (m telegramMonitor) findIncident(id string, state *telegramState) (telegramIncident, bool) {
	for key, text := range m.issues {
		incident := m.incident(key, text, state.Alerts[key], m.observedAt)
		if incident.id() == id {
			return incident, true
		}
	}
	for _, incident := range state.Recovered {
		if incident.id() == id {
			return incident, true
		}
	}
	return telegramIncident{}, false
}

func (m telegramMonitor) incidentDetail(incident telegramIncident) telegramPage {
	label, cause, _ := strings.Cut(incident.Text, "\n")
	recovery := "Open"
	if !incident.ResolvedAt.IsZero() {
		recovery = "Recovered " + telegramTime(incident.ResolvedAt)
	}
	return telegramPage{
		Text: fmt.Sprintf("WildPaqet · Incident details\n\n%s\nStarted: %s\nDuration: %s\nStatus: %s\n\nObserved cause\n%s",
			label, telegramTime(incident.StartedAt), incident.duration(m.observedAt), recovery, cause),
		Headings: []string{"Observed cause"},
		Buttons:  telegramNavigation("wp:detail:" + incident.id()),
	}
}

func (a telegramAPI) handleCallback(ctx context.Context, state *telegramState, monitor telegramMonitor, query telegramCallback) error {
	if query.ID == "" {
		return nil
	}
	note := ""
	var err error
	if state.Chat != 0 && query.From.ID == state.Chat && query.Message != nil &&
		query.Message.Chat.Type == "private" && query.Message.Chat.ID == state.Chat &&
		query.Message.ID > 0 && query.Message.Date > 0 {
		if action, ok := strings.CutPrefix(query.Data, "wp:"); ok && len(query.Data) <= 64 {
			if handled, answer, noticeErr := a.handleNotice(ctx, state, monitor, query.Message, action); handled {
				note, err = answer, noticeErr
			} else {
				page := monitor.dashboard(action, state)
				if page.Text != "" {
					err = a.showPage(ctx, state.Token, state.Chat, query.Message.ID, page)
				} else {
					note = "Send /menu to open the dashboard."
				}
			}
		}
	}
	if apiErr, ok := err.(*telegramAPIError); ok && apiErr.staleEdit {
		note = "This message is unavailable. Send /menu."
		err = nil
	}
	reply, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = a.call(reply, state.Token, "answerCallbackQuery", map[string]any{"callback_query_id": query.ID, "text": note}, nil)
	return err
}

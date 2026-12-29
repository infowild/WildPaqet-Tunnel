package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"time"
)

func (c *Controller) setTelegramBackupSchedule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Enabled == nil {
		http.Error(w, "Choose whether to send daily backups", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.telegram == nil || c.telegram.Chat == 0 {
		http.Error(w, "Pair a private Telegram chat before scheduling backups", http.StatusConflict)
		return
	}
	if c.telegram.BackupEnabled == *req.Enabled {
		respond(w, telegramView(c.telegram))
		return
	}
	next := *c.telegram
	var revision [12]byte
	_, _ = rand.Read(revision[:])
	next.Revision = hex.EncodeToString(revision[:])
	next.BackupEnabled, next.BackupDue, next.BackupError = *req.Enabled, time.Time{}, ""
	if next.BackupEnabled {
		next.BackupDue = time.Now().UTC().Add(24 * time.Hour)
	}
	c.writeTelegramSettings(w, &next)
}

func (a telegramAPI) deliverBackup(ctx context.Context, token string, chat int64, doc panelBackupDocument) error {
	var secret [24]byte
	_, _ = rand.Read(secret[:])
	password := hex.EncodeToString(secret[:])
	archive, err := encodePanelBackup(password, doc)
	if err != nil {
		return err
	}
	// Stream the archive between the two multipart boundaries without
	// making a second large copy of it.
	var envelope bytes.Buffer
	form := multipart.NewWriter(&envelope)
	if err := form.WriteField("chat_id", strconv.FormatInt(chat, 10)); err != nil {
		return err
	}
	// The recipient must be able to save the archive for a later restore.
	if err := form.WriteField("caption", "WildPaqet daily backup\nBackup passphrase: "+password); err != nil {
		return err
	}
	if _, err := form.CreateFormFile("document", "wildpaqet-"+doc.CreatedAt.Format("20060102T150405Z")+".wpaqbackup"); err != nil {
		return err
	}
	prefix := envelope.Len()
	if err := form.Close(); err != nil {
		return err
	}
	body := io.MultiReader(bytes.NewReader(envelope.Bytes()[:prefix]), bytes.NewReader(archive), bytes.NewReader(envelope.Bytes()[prefix:]))
	client := *a.client
	client.Timeout = 75 * time.Second
	return (telegramAPI{client: &client}).request(ctx, token, "sendDocument", form.FormDataContentType(), body, int64(envelope.Len()+len(archive)), nil)
}

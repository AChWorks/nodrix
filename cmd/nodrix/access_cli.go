package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/alexedwards/argon2id"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type accessPreparation struct {
	ID         string `json:"id"`
	Revision   string `json:"revision"`
	Action     string `json:"action"`
	Change     string `json:"change"`
	Credential string `json:"credential,omitempty"`
}

// Prepare locally without contacting the Controller. Retain exact revision
// and request bytes before admission so a lost response never loses the
// newly generated credential. No token in argv, stdout or the request.
func prepareAccessRequest(ctx context.Context, action, path, destination string) (accessPreparation, error) {
	var result accessPreparation
	if !filepath.IsAbs(path) || !filepath.IsAbs(destination) {
		return result, diagnostic.Known("access.prepare", "validation", errors.New("select absolute protected input and new private output directory"))
	}
	if action == "human-account" || strings.HasPrefix(action, "human-connection-") {
		return prepareHumanAccessRequest(ctx, action, path, destination)
	}
	var token string
	var body any
	if action == "revoke" {
		var v controller.AccessRevocation
		if err := readSelectedConfig(path, &v); err != nil {
			return result, err
		}
		v, err := prepareAccessRevocation(v)
		if err != nil {
			return result, err
		}
		result.ID, result.Revision, body = v.ID, v.Revision, v
	} else {
		var v controller.AccessChange
		if err := readSelectedConfig(path, &v); err != nil {
			return result, err
		}
		var err error
		v, token, err = prepareAccessChange(action, v)
		if err != nil {
			return result, err
		}
		result.ID, result.Revision, body = v.ID, v.Revision, v
	}
	result.Action = "access-save"
	if action == "revoke" {
		result.Action = "access-revoke"
	}
	return publishAccessPreparation(ctx, destination, result, body, token)
}

func publishAccessPreparation(ctx context.Context, destination string, result accessPreparation, body any, token string) (accessPreparation, error) {
	result.Change = filepath.Join(destination, "change.json")
	if token != "" {
		result.Credential = filepath.Join(destination, "token")
	}
	published, err := privatefs.Publish(ctx, destination, "access.prepare", ".nodrix-access-", func(root *os.Root, _ string) error {
		if token != "" {
			if e := privatefs.WriteFile(root, "token", 0600, func(w io.Writer) error { _, e := io.WriteString(w, token+"\n"); return e }); e != nil {
				return e
			}
		}
		return privatefs.WriteFile(root, "change.json", 0600, func(w io.Writer) error { return json.NewEncoder(w).Encode(body) })
	})
	if !published {
		return accessPreparation{}, err
	}
	return result, err
}

// Human management reuses the verified local Owner socket and the same
// private preparation publication as standalone clients.
type humanAccountSelection struct {
	controller.HumanAccountChange
	PasswordFile string `json:"password_file,omitempty"`
}

func prepareHumanAccessRequest(ctx context.Context, action, path, destination string) (accessPreparation, error) {
	var result accessPreparation
	var body any
	var token string
	invalid := func(message string) error {
		return diagnostic.Known("access.human.prepare", "validation", errors.New(message))
	}
	if action == "human-account" {
		var selected humanAccountSelection
		if err := readSelectedConfig(path, &selected); err != nil {
			return result, err
		}
		v := selected.HumanAccountChange
		if v.Revision != "" {
			return result, invalid("next account revision is generated")
		}
		v.Revision = diagnostic.NewRequestID()
		if selected.PasswordFile != "" {
			f, err := openConfig(selected.PasswordFile)
			if err != nil {
				return result, diagnostic.Wrap("access.human.password_file", err)
			}
			raw, err := io.ReadAll(f)
			f.Close()
			if err != nil {
				return result, diagnostic.Wrap("access.human.password_file", err)
			}
			password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
			if password == "" {
				return result, invalid("selected password file is empty")
			}
			v.PasswordHash, err = argon2id.CreateHash(password, argon2id.DefaultParams)
			if err != nil {
				return result, diagnostic.Wrap("access.human.password_hash", err)
			}
		}
		if err := controller.ValidateHumanAccountChange(v); err != nil {
			return result, err
		}
		result.ID, result.Revision, result.Action = v.ID, v.Revision, "human-account-save"
		body = controller.HumanAccountAdminChange{HumanAccountChange: v, PreparedPasswordHash: v.PasswordHash}
	} else {
		var v controller.LinkedConnectionChange
		if err := readSelectedConfig(path, &v); err != nil {
			return result, err
		}
		if v.Revision != "" || v.CredentialSHA256 != "" || v.Revoke {
			return result, invalid("select connection fields without generated revision, credential or revoke flag")
		}
		v.Revision = diagnostic.NewRequestID()
		switch action {
		case "human-connection-issue":
			var err error
			token, err = controller.NewAccessToken()
			if err != nil {
				return result, err
			}
			v.CredentialSHA256 = protocol.Digest([]byte(token))
		case "human-connection-edit":
		case "human-connection-revoke":
			v.Revoke = true
		default:
			return result, invalid("select an existing human access preparation action")
		}
		if err := controller.ValidateLinkedConnectionChange(v); err != nil {
			return result, err
		}
		result.ID, result.Revision, result.Action = v.ID, v.Revision, "human-connection-save"
		body = v
	}
	return publishAccessPreparation(ctx, destination, result, body, token)
}

func prepareAccessRevocation(v controller.AccessRevocation) (controller.AccessRevocation, error) {
	if v.Revision != "" || !protocol.ValidID(v.ID) || !diagnostic.ValidRequestID(v.ExpectedRevision) {
		return v, diagnostic.Known("access.prepare", "validation", errors.New("select client and expected revision; next revision is generated"))
	}
	v.Revision = diagnostic.NewRequestID()
	return v, nil
}
func prepareAccessChange(action string, v controller.AccessChange) (controller.AccessChange, string, error) {
	if v.Revision != "" || v.CredentialSHA256 != "" {
		return v, "", diagnostic.Known("access.prepare", "validation", errors.New("prepare a new request without generated revision or credential digest"))
	}
	v.Revision = diagnostic.NewRequestID()
	var token string
	switch action {
	case "issue":
		var err error
		token, err = controller.NewAccessToken()
		if err != nil {
			return v, "", err
		}
		v.CredentialSHA256 = protocol.Digest([]byte(token))
	case "edit":
		if v.ExpectedRevision == "" {
			return v, "", diagnostic.Known("access.prepare", "validation", errors.New("select existing exact revision for a grant edit"))
		}
	default:
		return v, "", diagnostic.Known("access.prepare", "validation", errors.New("select issue, edit or revoke"))
	}
	if err := controller.ValidateAccessChange(v); err != nil {
		return v, "", err
	}
	return v, token, nil
}
func runAccessCommand(ctx context.Context, args []string, out, stderr io.Writer) error {
	f := flag.NewFlagSet("access", flag.ContinueOnError)
	f.SetOutput(stderr)
	path := f.String("selection", "", "protected exact client selection JSON")
	dest := f.String("output", "", "new private output directory")
	f.Usage = func() {
		fmt.Fprintln(stderr, "Usage: nodrix access -selection /absolute/selection.json -output /absolute/new-directory issue|edit|revoke|human-account|human-connection-issue|human-connection-edit|human-connection-revoke")
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return diagnostic.Known("access.arguments", "validation", errors.New("invalid access preparation arguments"))
	}
	if f.NArg() != 1 || (*path == "" || *dest == "") {
		f.Usage()
		return diagnostic.Known("access.arguments", "validation", errors.New("select access preparation action and paths"))
	}
	v, err := prepareAccessRequest(ctx, f.Arg(0), *path, *dest)
	if v.Change != "" {
		return errors.Join(err, emitRecovery(out, v))
	}
	return err
}

// The console consumes the same retained preparation as the structured
// command; a successful preparation does not activate the credential.
func (c *operatorConsole) guidedAccess() error {
	action, err := c.required("Action (issue/edit/revoke; human-account; human-connection-issue/edit/revoke)", "عملیات (issue/edit/revoke؛ human-account؛ human-connection-issue/edit/revoke)", "")
	if err != nil {
		return err
	}
	selection, err := c.required("Protected access selection JSON path", "مسیر JSON محافظت‌شده انتخاب دسترسی", "")
	if err != nil {
		return err
	}
	destination, err := c.required("New private output directory", "پوشه خصوصی جدید خروجی", "")
	if err != nil {
		return err
	}
	v, err := prepareAccessRequest(c.ctx, action, selection, destination)
	if v.Change != "" {
		if e := c.show(v); e != nil {
			return errors.Join(err, e)
		}
	}
	if err != nil {
		return err
	}
	c.line("Prepared only. Keep the credential file private. Review the retained change before admission.", "فقط آماده شد؛ فایل Credential را محرمانه نگه دارید و تغییر ذخیره‌شده را پیش از ارسال بررسی کنید.")
	return nil
}

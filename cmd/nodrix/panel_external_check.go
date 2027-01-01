package main

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// One submitted form represents one explicit disclosure. Never infer the
// public address from a path, copy a private probe or use query parameters.
func publicCheckForm(r *http.Request) (controller.ExternalCheck, bool) {
	f := r.PostForm
	var check controller.ExternalCheck
	for _, key := range []string{"revision", "writer_generation", "request_id", "check_method", "address", "confirm_public"} {
		if len(f[key]) != 1 {
			return check, false
		}
	}
	revision, err := catalogRevision(f.Get("revision"))
	if err != nil || len(f["port"]) > 1 {
		return check, false
	}
	var port uint64
	if raw := f.Get("port"); raw != "" {
		port, err = strconv.ParseUint(raw, 10, 16)
		if err != nil || port == 0 {
			return check, false
		}
	}
	check = controller.ExternalCheck{
		Kind: r.PathValue("kind"), ID: r.PathValue("id"), Revision: revision, WriterGeneration: f.Get("writer_generation"),
		Provider: controller.CheckHostProvider, Method: f.Get("check_method"), Address: strings.TrimSpace(f.Get("address")), Port: uint16(port),
		ConfirmPublic: f.Get("confirm_public") == "yes", RequestID: f.Get("request_id"),
	}
	return check, check.Validate() == nil
}

func (p *panel) externalCheck(w http.ResponseWriter, r *http.Request, s panelSession) {
	if !panelForm(w, r, s) {
		return
	}
	kind, id := r.PathValue("kind"), r.PathValue("id")
	if (kind != "workflow" && kind != "group") || !protocol.ValidID(id) {
		http.NotFound(w, r)
		return
	}
	human := s.Human != nil
	page, target := "connection_detail", connectionLink(human, kind, id)
	if r.PostForm.Get("return_to") == "monitoring" {
		page = "monitoring"
		target = monitoringBase(human) + "?" + url.Values{"view": {"connections"}, "kind": {kind}, "id": {id}}.Encode()
	}
	target += "#external-check"
	var v panelPage
	var ok bool
	if human {
		v, ok = p.humanCatalogPage(w, r, s, "connection_detail", connectionBase(true))
	} else {
		v, ok = p.livePage(w, r, s, "connection_detail")
	}
	if !ok {
		return
	}
	failure := func(status int, key string) {
		v.Error = panelText(v.Lang, key)
		v.Ops.Form = map[string]string{"external_return": target}
		p.render(w, r, v, status)
	}
	check, valid := publicCheckForm(r)
	if !valid {
		failure(http.StatusUnprocessableEntity, "external_invalid")
		return
	}
	ctx, cancel := p.operationContext(r)
	defer cancel()
	if human {
		if _, f := humanCatalogCall[controller.ExternalReport](p, ctx, s, "external_check", check); f != nil {
			v.RequestID = f.RequestID
			failure(f.Status, publicCheckError(f.Class))
			return
		}
	} else {
		if _, err := p.backup.store.RunExternalCheck(ctx, check, "panel-owner:"+p.cfg.Owner); err != nil {
			d := diagnostic.Describe(err)
			failure(http.StatusUnprocessableEntity, publicCheckError(d.Class))
			return
		}
	}
	// Submission does not imply permission to read the report. Redirect
	// to a fresh, independently scoped read, never echo provider output.
	p.flash(r, page, "external_submitted", check.RequestID)
	p.redirect(w, r, target)
}

func publicCheckError(class string) string {
	switch class {
	case "validation":
		return "external_invalid"
	case "conflict":
		return "external_changed"
	case "denied":
		return "external_denied"
	default:
		return "external_uncertain"
	}
}

func externalTarget(ip string, port uint16) string {
	if port == 0 {
		return ip
	}
	return net.JoinHostPort(ip, strconv.Itoa(int(port)))
}

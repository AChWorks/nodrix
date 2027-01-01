package main

import (
	"net/http"
	"net/url"

	"github.com/AChWorks/nodrix/internal/controller"
)

func (p *panel) operationalCapabilities(w http.ResponseWriter, r *http.Request, s panelSession) {
	v, ok := p.livePage(w, r, s, "capabilities")
	if !ok {
		return
	}
	v.Ops.Query.Node = r.PathValue("node")
	values, err := url.ParseQuery(r.URL.RawQuery)
	for _, key := range []string{"source_age", "receipt_age", "contact_age"} {
		v.Ops.Form[key] = values.Get(key)
	}
	if langs, present := values["lang"]; present {
		if len(langs) != 1 || (langs[0] != "en" && langs[0] != "fa") {
			err = controller.ErrBrowseQuery
		}
		values.Del("lang")
	}
	if err != nil {
		p.fail(w, r, v, "capabilities.query", controller.ErrBrowseQuery)
		return
	}
	policy, err := p.backup.store.ParseDiscoveryPolicy(values.Encode())
	if err != nil {
		p.fail(w, r, v, "capabilities.query", controller.ErrBrowseQuery)
		return
	}
	v.Ops.Form["source_age"] = policy.SourceMaxAge.String()
	v.Ops.Form["receipt_age"] = policy.ReceiptMaxAge.String()
	v.Ops.Form["contact_age"] = policy.ContactMaxAge.String()
	ctx, cancel := p.operationContext(r)
	defer cancel()
	report, err := p.backup.store.ReadNodeDiscovery(ctx, v.Ops.Query.Node, policy)
	if err != nil {
		p.fail(w, r, v, "capabilities", err)
		return
	}
	v.Ops.Discovery = &report
	v.Ops.ReadComplete = true
	p.render(w, r, v, 200)
}

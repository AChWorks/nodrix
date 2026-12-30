package main

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Reuse the Web editor's typed projection and parsing. Pressing Enter
// retains the observed value; /clear explicitly restores native omission.
func (c *operatorConsole) guidedConfigurationTarget(j controller.Job) (protocol.Resource, error) {
	o := &panelOperations{}
	fillConfigurationForm(o, j)
	if o.NativeEdit == nil {
		return protocol.Resource{}, errors.New("select an inspected managed Backhaul or FRP member")
	}
	if err := c.show(j.Command.Resource); err != nil {
		return protocol.Resource{}, err
	}
	c.line("Enter retains the setting; /clear selects an empty or omitted value. Material references, role and activation are retained. Applying changes may restart this member.", "Enter مقدار فعلی را حفظ می‌کند؛ /clear مقدار را خالی می‌کند. مراجع مواد، نقش و وضعیت فعال‌سازی حفظ می‌شوند. اعمال تغییر ممکن است همین عضو را راه‌اندازی مجدد کند.")
	v := editNativeFieldValues(o)
	ask := func(k, current string) (string, error) {
		x, e := c.ask(k, k, current)
		if x == "/clear" {
			x = ""
		}
		return x, e
	}
	edit := func(keys ...string) error {
		for _, k := range keys {
			x, e := ask(k, v.Get(k))
			if e != nil {
				return e
			}
			v.Set(k, x)
		}
		return nil
	}
	rows := func(keys []string, old []map[string]string) error {
		raw, e := c.ask("Number of rows", "تعداد ردیف‌ها", strconv.Itoa(len(old)))
		if e != nil {
			return e
		}
		n, e := strconv.Atoi(raw)
		if e != nil || n < 0 {
			return errors.New("select a nonnegative row count")
		}
		for _, k := range keys {
			v.Del(k)
		}
		proxy := slices.Equal(keys, frpProxyFields)
		for i := 0; i < n; i++ {
			row := url.Values{}
			for _, k := range keys {
				current := ""
				if i < len(old) {
					current = old[i][k]
				}
				if proxy && slices.Contains(frpProxyOptionKeys, k) {
					row.Set(k, current)
					continue
				}
				x, e := ask(fmt.Sprintf("%d. %s", i+1, k), current)
				if e != nil {
					return e
				}
				row.Set(k, x)
			}
			if proxy {
				if err := c.guidedFRPOptions(row, "proxy", false); err != nil {
					return err
				}
			}
			if err := c.appendConnectionRow(v, row, keys); err != nil {
				return err
			}
		}
		return nil
	}
	r := j.Command.Resource
	if b := r.Backhaul; b != nil {
		if err := edit("tunnel"); err != nil {
			return r, err
		}
		if b.Role == protocol.BackhaulServer {
			if profile, _ := protocol.BackhaulProfile(b.Transport); profile.AcceptUDP {
				if err := edit("accept_udp"); err != nil {
					return r, err
				}
			}
			if b.Native == nil {
				if err := edit("entry", "backend_endpoint"); err != nil {
					return r, err
				}
			} else if err := rows(backhaulMappingFields, o.NativeEdit.Mappings); err != nil {
				return r, err
			}
		}
		if b.Native != nil {
			for _, f := range connectionBackhaulFields("backhaul:"+b.Transport, b.Role) {
				if err := edit(f.Key); err != nil {
					return r, err
				}
			}
		}
	} else if r.FRP.Server != nil {
		if err := edit("frp_control", "frp_proxy_bind", "frp_force_tls", "frp_registration_bind"); err != nil {
			return r, err
		}
		if err := rows(frpPortFields, o.FRPPortRows); err != nil {
			return r, err
		}
	} else {
		if err := edit("frp_server", "frp_source", "frp_user", "frp_client_id", "frp_enable_tls", "frp_server_name", "frp_system_ca", "frp_login_fail_exit"); err != nil {
			return r, err
		}
		if err := rows(frpProxyFields, o.FRPProxyRows); err != nil {
			return r, err
		}
	}
	if r.FRP != nil {
		if err := c.guidedFRPOptions(v, o.Form["role"], false); err != nil {
			return r, err
		}
	}
	return readNativeConfigurationTarget(r, v)
}

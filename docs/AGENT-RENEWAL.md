# Agent management certificate renewal

This applies to the Agent's outbound management mTLS identity. Invitation
deadlines, one-use enrollment, Node ID, history, Controller epoch, writer
binding, grants and revocation stay independent of leaf validity. Neither
the Controller serving certificate nor a CA is renewed here.

## Managed operation

Fresh ordinary Controller setup pins its dedicated client issuer in the
protected Controller configuration. For a separately configured Controller,
`client_renewal` is optional. Its fields are `certificate` (absolute public
issuer chain path), `key` (absolute protected issuer private-key path) and
`sha256` (lowercase SHA-256 of that chain as canonical public PEM, issuer
first). Use the existing trust preparation's `client_ca_sha256` for the
ordinary client CA. The issuer must already be trusted for client auth and
separate from the serving key. No new issuer, root, listener or public
service is established. Restart the Controller after changing the selection.

A current enrolled leaf signed directly by this exact verified issuer,
with the Node ID as its common name, qualifies for automatic renewal.
Other client credentials continue with explicit manual renewal. During the
last third of the leaf lifetime, a successful management session triggers
the exchange. The new lifetime equals the previous certificate's duration,
clipped to a trusted chain's validity. No issuance occurs if the issuer
cannot extend the leaf. Allow time for polling, outages, clock correction
and retries. A long polling interval is shortened to wake at the renewal
window and to retry before expiry after a failed session or exchange.
Expired clients cannot request automatic issuance. A valid staged successor
can still prove itself after the old leaf expires.

1. The Agent persists a new private key and signed CSR before requesting
   issuance over its authenticated session. The Controller locks the
   current writer and enrolled node, checks the exact active revision and
   saves the public result. A repeated CSR returns the same certificate.
2. The Agent verifies and durably stages the issued chain. It opens a
   fresh mTLS connection using the new key, with the same server name,
   trust, writer pin and selected direct or transparent route.
3. Only a matching proof from that successor commits the Controller's
   active digest change. The old certificate then fails subsequent
   authentication. If the reply is lost, the Agent retries proof with
   the staged pair before relying on its old credential. Already admitted
   work and native tunnels are independent of this transition.

The Agent maintains a mode-0600 file beside its protected journal,
`<journal>.credential-<enrollment-leaf-DER-SHA256>.json`. Keep the original
configured pair and this state together. Back them up privately with the
Agent stopped. The state **contains private keys**. Never send it to the
Controller or include it in diagnostics. It is intentionally outside
journal exports. The ordinary Controller database backup retains public
transition records. Protect the issuer key separately. Restore proposals
clear `client_renewal` so an archived file path cannot select a signing key
on the destination. Select the destination issuer explicitly after trust
reconciliation. For a writer handover use the effective public chain below.
A pending proof belongs only to its original writer.

## Inspect and reconcile

Use the authorized local Controller owner account and actual configured
Unix socket. Set `SOCKET` and `NODE` to those exact selections.

```sh
url="http://localhost/v1/nodes/$NODE/credential"
curl --fail --unix-socket "$SOCKET" "$url"
```

`previous_sha256` is the active leaf DER digest for a new selection.
`next_sha256` is the pending candidate, empty when none is reserved.
On the Agent, set `CONFIG` to its absolute protected configuration path.

```sh
nodrix enrollment credential -config "$CONFIG" -pem |
  openssl x509 -noout -dates -fingerprint -sha256
```

Compare the fingerprint without separators, in lowercase. The original
enrollment export retains its original digest. Confirm the Agent log
`Agent client credential activated` and subsequent authenticated contact.
For `Agent credential transition incomplete`, inspect clock, routes,
Controller logs, issuer validity, key access and free space. Restore the
missing dependency and let the same Agent retry. Do not generate a
different CSR or replay a join to resolve an uncertain response.

## Manual or external recovery

For an expired or externally managed client, obtain a valid client
certificate chain for a new Node-local key from an issuer already trusted
by the Controller. Keep the key private to the Agent account. A revoked
Node cannot be recovered by this path. If the old credential may be
compromised, address that exposure separately. A staged change leaves the
old credential authorized until proof.

1. Read the Controller selection above, then stop the selected Agent and
   preserve its existing files. Set `PREVIOUS` to the observed active
   digest. Use absolute `CERT` and `KEY` paths as the Agent account.
   If a pending selection must be abandoned, explicitly add
   `-supersede "$PENDING"` with its exact observed digest.

   ```sh
   umask 077
   nodrix enrollment credential -config "$CONFIG" -certificate "$CERT" \
     -key "$KEY" -previous "$PREVIOUS" > recovery.json
   ```

2. Transfer only the successful public selection document through an
   authenticated channel. Independently check the Node, epoch, writer,
   previous digest and new leaf fingerprint. As the local Controller
   owner, stage the exact reviewed selection.

   ```sh
   curl --fail --unix-socket "$SOCKET" -H 'Content-Type: application/json' \
     --data-binary @recovery.json "$url"
   ```

3. Start the selected Agent. Its fresh authenticated proof completes the
   transition, including when the old leaf has expired. Verify both
   observations above. After a lost owner reply, read the current selection
   before retrying. An exact pending selection can be repeated. A changed
   active digest requires reconciliation. Never restore an old SQL row
   or retired credential to undo an activation. Use a fresh selected
   trusted replacement if another transition is needed.

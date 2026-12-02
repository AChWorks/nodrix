package protocol

import "crypto/x509"

// The empty generation is the ordinary legacy installation contract.
// A recovered writer uses a fresh, independently selected TLS public
// key. The stable epoch still names the data/receipt/telemetry lineage.
// No separate signing service, shared secret, clock or sequence limit.
func ValidWriterGeneration(value string) bool { return value == "" || ValidDigest(value) }

func WriterKey(cert *x509.Certificate) string {
	if cert == nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
		return ""
	}
	return Digest(cert.RawSubjectPublicKeyInfo)
}

package engine

import (
	"encoding/json"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Backhaul keeps its exact persisted marker/receipt format. Shared native
// file ownership and removal transactions also support other typed layouts.
var backhaulFileLayout = nativeFileLayout{Config: "config.toml"}

func backhaulIdentity(v protocol.Resource, binary string) nativeInstanceIdentity {
	spec, _ := json.Marshal(v)
	return nativeInstanceIdentity{Resource: v.Key(), Spec: protocol.Digest(spec), Binary: binary}
}
func (b Backhaul) identity(v protocol.Resource) nativeInstanceIdentity {
	i := backhaulIdentity(v, b.Digest)
	_, unit := b.instance(v)
	i.Unit = noncanonicalUnit(unit, "nodrix-backhaul@"+protocol.Digest([]byte(v.Key()))+".service")
	return i
}
func beginBackhaulRemoval(dir string, marker []byte, uid uint32) error {
	return beginNativeRemoval(dir, marker, uid, backhaulFileLayout)
}
func readBackhaulRemoval(v protocol.Resource, dir, binary string, uid uint32) (*backhaulRemoval, error) {
	return readNativeRemoval(backhaulIdentity(v, binary), dir, uid, backhaulFileLayout)
}
func (b Backhaul) removal(v protocol.Resource, dir string) (*backhaulRemoval, error) {
	return readNativeRemoval(b.identity(v), dir, 0, backhaulFileLayout)
}
func checkBackhaulVisibleAbsence(dir string, uid uint32) error {
	return checkNativeVisibleAbsence(dir, uid)
}
func confirmBackhaulAbsence(dir string, uid uint32, syncDirectory func(string) error) error {
	return confirmNativeAbsence(dir, uid, syncDirectory)
}
func finishBackhaulRemoval(v protocol.Resource, dir, binary string, uid uint32, remove, syncDirectory func(string) error) error {
	return finishNativeRemoval(backhaulIdentity(v, binary), dir, uid, backhaulFileLayout, remove, syncDirectory)
}

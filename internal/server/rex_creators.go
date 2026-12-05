package server

import (
	"bytes"
	_ "embed"
	"encoding/json"

	"github.com/lockwo/openrex/internal/apitypes"
)

// rexBlockCreatorsDoc is block_creator.list's creators as the revision-31
// server describes them, with HOST_ID standing for the server's host ID.
//
// go run ./tools/rexgen reference -rex /path/to/rex regenerates it.
//
//go:embed rex_block_creators.json
var rexBlockCreatorsDoc []byte

var rexBlockCreatorList = func() (list []json.RawMessage) {
	if err := json.Unmarshal(rexBlockCreatorsDoc, &list); err != nil {
		panic(err)
	}
	return list
}()

// rexBlockCreators answers block_creator.list.
func (s *Server) rexBlockCreators(raw json.RawMessage) (any, error) {
	if err := rexNetapiStruct("block_creator.list", raw, &apitypes.BlockCreatorListInput{}); err != nil {
		return nil, err
	}
	host, _ := json.Marshal(s.RexHostID)
	fsName := []byte(`{"name":"` + fsCreator + `"`)
	creators := make([]json.RawMessage, 0, len(rexBlockCreatorList))
	for _, c := range rexBlockCreatorList {
		if s.aux.noFS && bytes.HasPrefix(c, fsName) {
			continue
		}
		creators = append(creators, bytes.Replace(c, []byte(`"HOST_ID"`), host, 1))
	}
	return struct {
		Creators []json.RawMessage `json:"creators"`
	}{creators}, nil
}

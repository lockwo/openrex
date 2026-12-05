package server

import (
	"encoding/json"

	"github.com/google/uuid"
	"github.com/lockwo/openrex/internal/apitypes"
)

// session.view's result, in Rex's member order.

type rexSessionView struct {
	Revision       int64           `json:"revision"`
	SessionID      string          `json:"session_id"`
	Label          string          `json:"label"`
	ActiveWindowID string          `json:"active_window_id,omitempty"`
	Windows        []rexWindowView `json:"windows,omitempty"`
}

type rexWindowView struct {
	WindowID           string         `json:"window_id"`
	Label              string         `json:"label"`
	FocusedBlockID     string         `json:"focused_block_id"`
	ZoomedBlockID      string         `json:"zoomed_block_id,omitempty"`
	TiledZoomedBlockID string         `json:"tiled_zoomed_block_id,omitempty"`
	Layers             []rexLayerView `json:"layers"`
}

type rexLayerView struct {
	LayerID string         `json:"layer_id"`
	Kind    string         `json:"kind"`
	Bounds  rexRect        `json:"bounds"`
	State   string         `json:"state,omitempty"`
	Layout  *rexNodeView   `json:"layout"`
	Blocks  []rexViewBlock `json:"blocks"`
}

type rexNodeView struct {
	Rect    rexRect       `json:"rect"`
	BlockID string        `json:"block_id,omitempty"`
	Split   *rexSplitView `json:"split,omitempty"`
}

type rexSplitView struct {
	SplitID   string       `json:"split_id"`
	Direction string       `json:"direction"`
	Ratio     float64      `json:"ratio"`
	Before    *rexNodeView `json:"before"`
	After     *rexNodeView `json:"after"`
}

type rexViewBlock struct {
	BlockID     string `json:"block_id"`
	Label       string `json:"label"`
	CreatorName string `json:"creator_name"`
	Flavor      string `json:"flavor"`
	HostID      string `json:"host_id"`
	Owner       string `json:"owner,omitempty"`
}

// rexNode describes a layout with rect in the layer's own unit square,
// reporting each node's rectangle in the window through the layer's frame.
func (p *pane) rexNode(rect, frame rexRect) *rexNodeView {
	if p == nil {
		return nil
	}
	if p.BlockID != "" {
		return &rexNodeView{Rect: rect.in(frame), BlockID: p.BlockID}
	}
	ratio := p.Ratio
	if ratio == 0 {
		ratio = 0.5
	}
	direction := "horizontal"
	if p.Direction == "below" {
		direction = "vertical"
	}
	a, b := p.rexSplitRects(rect)
	return &rexNodeView{Rect: rect.in(frame), Split: &rexSplitView{p.SplitID, direction, ratio, p.First.rexNode(a, frame), p.Second.rexNode(b, frame)}}
}

func (s *Server) rexView(se *session) *rexSessionView {
	view := &rexSessionView{Revision: se.Revision, SessionID: se.ID, Label: se.Label}
	if len(se.Windows) != 0 {
		view.Windows = make([]rexWindowView, len(se.Windows))
	}
	for i, w := range se.Windows {
		// Blocks lists each layer's leaves in turn, the tiled layout first.
		rest := w.Blocks
		blocks := func(p *pane) []rexViewBlock {
			n := p.count()
			out := make([]rexViewBlock, n)
			for k, b := range rest[:n] {
				out[k] = rexViewBlock{b.ID, b.Label, b.creator(), b.flavor(), s.RexHostID, s.blockOwnerLocked(b.ID)}
			}
			rest = rest[n:]
			return out
		}
		bounds := rexRect{0, 0, 1, 1}
		layers := make([]rexLayerView, 0, 1+len(w.Layers))
		layers = append(layers, rexLayerView{LayerID: w.tiledLayerID(), Kind: "tiled", Bounds: bounds, Layout: w.Layout.rexNode(bounds, bounds), Blocks: blocks(w.Layout)})
		for _, l := range w.Layers {
			lv := rexLayerView{LayerID: l.ID, Kind: "floating", Bounds: l.Bounds, Layout: l.Layout.rexNode(bounds, l.Bounds), Blocks: blocks(l.Layout)}
			if l.Minimized {
				lv.State = "minimized"
			}
			layers = append(layers, lv)
		}
		view.Windows[i] = rexWindowView{WindowID: w.ID, Label: w.Label, FocusedBlockID: w.focusedBlock(), ZoomedBlockID: w.zoomedBlock(), TiledZoomedBlockID: w.TiledZoom, Layers: layers}
	}
	if j := se.activeWindow(); j >= 0 {
		view.ActiveWindowID = se.Windows[j].ID
	}
	return view
}

// rexDescribeBlock answers session.describe_block for a block of any type.
func (s *Server) rexDescribeBlock(raw json.RawMessage) (any, error) {
	sid, keys, err := rexNetapiSession("session.describe_block", raw)
	if err != nil {
		return nil, err
	}
	var in struct {
		BlockID apitypes.BlockID `json:"block_id"`
	}
	if err := rexInputDecode(raw, &in); err != nil {
		return nil, err
	}
	if err := rexSchema(keys, []string{"block_id"}, nil); err != nil {
		return nil, err
	}
	// A null or nil-UUID block names no block.
	bid := in.BlockID.String()
	if bid == "" {
		bid = "block:" + uuid.Nil.String()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, unavailable
	}
	i := s.tree.findSession(sid)
	if i < 0 {
		return nil, &sessionError{"session " + sid + " not found"}
	}
	se := &s.tree.Sessions[i]
	type result struct {
		Block rexBlockInfo    `json:"block"`
		API   json.RawMessage `json:"api"`
	}
	for _, w := range se.Windows {
		for k := range w.Blocks {
			if b := &w.Blocks[k]; b.ID == bid {
				return result{s.rexBlockInfo(*b, w.ID, s.blockOwnerLocked(b.ID)), blockAPI(b.creator()).api}, nil
			}
		}
	}
	if k := se.detachedIndex(bid); k >= 0 {
		b := &se.Detached[k]
		return result{s.rexBlockInfo(*b, "", s.blockOwnerLocked(b.ID)), blockAPI(b.creator()).api}, nil
	}
	return nil, &codedFault{404, "not_found", "block not found: " + bid}
}

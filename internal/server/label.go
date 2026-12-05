package server

import "math/rand/v2"

// Rex names an unlabeled session "adjective-noun", drawn uniformly and
// independently from these lists, and redraws a name another session already
// has. After sessionNameAttempts collisions it falls back to the ID-based
// label.
var (
	sessionAdjectives = [...]string{"amber", "arid", "bold", "brave", "calm", "cosmic", "crisp", "dawn", "drifting", "dusty", "eager", "electric", "fading", "floral", "gentle", "hidden", "humming", "icy", "lively", "lunar", "misty", "morning", "polished", "quiet", "restless", "rolling", "shy", "silent", "solar", "sparkling", "still", "sunlit", "tidal", "twilight", "wandering", "wispy"}
	sessionNouns      = [...]string{"atoll", "basin", "bay", "brook", "canyon", "cedar", "cliff", "cove", "dune", "ember", "fjord", "forest", "glade", "harbour", "hollow", "lagoon", "meadow", "mesa", "moor", "orchard", "pine", "prairie", "reef", "ridge", "river", "shoal", "sierra", "spire", "steppe", "summit", "thicket", "tundra", "valley", "willow", "alcove", "bluff", "creek", "delta", "grotto", "isle", "marsh", "narrows", "oasis", "quarry", "savanna", "strait", "terrace", "vale"}
	// sessionNameIndex draws an index in [0, n). Tests replace it.
	sessionNameIndex = rand.IntN
)

const sessionNameAttempts = 32

// defaultSessionLabel picks the label a new session keeps as its default:
// the one it shows when created without a label, and returns to when renamed
// to an empty label. Rex draws it even for a labeled session, against the
// labels sessions have now. The caller holds the topology lock.
func (s *Server) defaultSessionLabel(id string) string {
	taken := make(map[string]struct{}, len(s.tree.Sessions))
	for _, se := range s.tree.Sessions {
		taken[se.Label] = struct{}{}
	}
	for range sessionNameAttempts {
		name := sessionAdjectives[sessionNameIndex(len(sessionAdjectives))] + "-" + sessionNouns[sessionNameIndex(len(sessionNouns))]
		if _, ok := taken[name]; !ok {
			return name
		}
	}
	return rexDefaultLabel("Session", id)
}

// sessionDefault is the label an empty rename restores. Layouts saved before
// default labels were kept fall back to the ID-based label.
func (se *session) sessionDefault() string {
	if se.DefaultLabel != "" {
		return se.DefaultLabel
	}
	return rexDefaultLabel("Session", se.ID)
}

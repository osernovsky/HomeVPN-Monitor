package subscription

import "fmt"

// Node keeps the original URI locally so a later caller can copy it or probe it.
type Node struct {
	ID        string `json:"-"`
	Name      string `json:"-"`
	URI       string `json:"-"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
	Supported bool   `json:"supported"`
	Active    bool   `json:"active"`
}

func (Node) String() string   { return "[subscription node]" }
func (Node) GoString() string { return "[subscription node]" }

type Snapshot struct {
	Nodes []Node
}

// Plan partitions retained identities by their change during this refresh.
type Plan struct {
	New         []string
	Existing    []string
	Disappeared []string
	Returned    []string
	Excluded    []string
}

type ChangeCounts struct {
	New         int `json:"new"`
	Existing    int `json:"existing"`
	Disappeared int `json:"disappeared"`
	Returned    int `json:"returned"`
	Excluded    int `json:"excluded"`
}

func (p Plan) counts() ChangeCounts {
	return ChangeCounts{
		New: len(p.New), Existing: len(p.Existing),
		Disappeared: len(p.Disappeared), Returned: len(p.Returned),
		Excluded: len(p.Excluded),
	}
}

type ClassCount struct {
	Transport   string `json:"transport"`
	Security    string `json:"security"`
	Supported   int    `json:"supported"`
	Unsupported int    `json:"unsupported"`
}

// Report is safe to publish without the associated snapshot or plan.
type Report struct {
	Format         string       `json:"format,omitempty"`
	Rows           int          `json:"rows"`
	Supported      int          `json:"supported"`
	Unsupported    int          `json:"unsupported"`
	Invalid        int          `json:"invalid"`
	Foreign        int          `json:"foreign"`
	Duplicates     int          `json:"duplicates"`
	Compatible     int          `json:"compatible"` // Fully tested, even on a preview.
	Accepted       int          `json:"accepted"`   // Active nodes after a successful SQLite commit.
	Committed      bool         `json:"committed"`
	ParserRejected int          `json:"parser_rejected"`
	XrayRejected   int          `json:"xray_rejected"`
	Uncommitted    int          `json:"uncommitted"`
	Classes        []ClassCount `json:"classes,omitempty"`
	Changes        ChangeCounts `json:"changes"`
}

type Result struct {
	Snapshot Snapshot `json:"-"`
	Plan     Plan     `json:"-"`
	Report   Report   `json:"report"`
}

func (r Result) String() string   { return fmt.Sprintf("%+v", r.Report) }
func (r Result) GoString() string { return r.String() }

func reconcile(previous Snapshot, qualified Qualification) (Snapshot, Plan) {
	old := make(map[string]Node, len(previous.Nodes))
	for _, node := range previous.Nodes {
		old[node.ID] = node
	}
	rejected := make(map[string]bool, len(qualified.RejectedParser)+len(qualified.RejectedXray))
	for _, id := range qualified.RejectedParser {
		rejected[id] = true
	}
	for _, id := range qualified.RejectedXray {
		rejected[id] = true
	}
	current := qualified.Accepted
	var plan Plan
	snapshot := Snapshot{Nodes: make([]Node, 0, len(previous.Nodes)+len(current))}
	for _, node := range current {
		prior, found := old[node.ID]
		switch {
		case !found:
			plan.New = append(plan.New, node.ID)
		case prior.Active:
			plan.Existing = append(plan.Existing, node.ID)
		default:
			plan.Returned = append(plan.Returned, node.ID)
		}
		delete(old, node.ID)
		snapshot.Nodes = append(snapshot.Nodes, node)
	}
	for _, node := range previous.Nodes {
		if _, absent := old[node.ID]; !absent {
			continue
		}
		if node.Active {
			if rejected[node.ID] {
				plan.Excluded = append(plan.Excluded, node.ID)
			} else {
				plan.Disappeared = append(plan.Disappeared, node.ID)
			}
			node.Active = false
		}
		snapshot.Nodes = append(snapshot.Nodes, node)
		delete(old, node.ID)
	}
	return snapshot, plan
}

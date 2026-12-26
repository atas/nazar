package kubeconfig

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"

	yaml "go.yaml.in/yaml/v3"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/display"
	"github.com/atas/nazar/core/k8s"
	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/yamlnode"
)

// Entries are the three kubeconfig entries nazar adds for a context
// (k8s design): cluster nazar-<context> (the server and its
// CA), user nazar-<context> (nazar's exec plugin, nothing else) and
// context <context> naming the two. Existing entries are never changed.
type Entries struct {
	Context       string
	Server        string // normalised (cluster.NormalizeServer)
	CAPEM         []byte
	TLSServerName string
	ProxyURL      string
	Command       string // the nazar CLI, a clean absolute path
}

// EntryName is the name of nazar's cluster and user entries for context.
func EntryName(context string) string { return "nazar-" + context }

// ErrSetUp: the set already holds exactly these entries.
var ErrSetUp = errors.New("kubeconfig: nazar's entries are there already")

// Change is one kubeconfig file to write.
type Change struct {
	Path     string
	New      bool   // the file does not exist yet
	Original []byte // what Data was made from
	Data     []byte
	Removed  []string // Remove: the entries removed, as "context hydra"
}

func (e Entries) check() error {
	if !config.ValidK8sContextName(e.Context) {
		return fmt.Errorf("invalid context name %s", display.Quote(e.Context))
	}
	if norm, err := cluster.NormalizeServer(e.Server); err != nil || norm != e.Server {
		return fmt.Errorf("invalid server %s", display.Quote(e.Server))
	}
	if _, err := cluster.CAHash(e.CAPEM); err != nil {
		return err
	}
	if !layout.CleanAbs(e.Command) {
		return fmt.Errorf("the nazar path %s is not a clean absolute path", display.Quote(e.Command))
	}
	return nil
}

// quote renders s as a YAML double-quoted scalar (a JSON string is one):
// a name like "true" or "123" stays a string and nothing in s can start
// another key.
func quote(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// itemText renders one list item, its dash at column indent.
func itemText(indent int, lines ...string) string {
	pad := strings.Repeat(" ", indent)
	var b strings.Builder
	for i, l := range lines {
		if i == 0 {
			b.WriteString(pad + "- " + l + "\n")
		} else {
			b.WriteString(pad + "  " + l + "\n")
		}
	}
	return b.String()
}

// items are the three entries' lines, by list.
func (e Entries) items() map[string][]string {
	n := EntryName(e.Context)
	cl := []string{"name: " + quote(n), "cluster:",
		"  server: " + quote(e.Server),
		"  certificate-authority-data: " + quote(base64.StdEncoding.EncodeToString(e.CAPEM))}
	if e.TLSServerName != "" {
		cl = append(cl, "  tls-server-name: "+quote(e.TLSServerName))
	}
	if e.ProxyURL != "" {
		cl = append(cl, "  proxy-url: "+quote(e.ProxyURL))
	}
	return map[string][]string{
		"clusters": cl,
		"users": {"name: " + quote(n), "user:", "  exec:",
			"    apiVersion: " + quote(k8s.ExecAPIVersion),
			"    command: " + quote(e.Command),
			"    args:", "    - \"k8s\"", "    - \"credential\"", "    - " + quote(e.Context),
			"    provideClusterInfo: true",
			"    interactiveMode: \"Never\"",
			"    installHint: " + quote("nazar is not installed at "+e.Command+"; reinstall nazar there, or point this entry's command at the nazar you have")},
		"contexts": {"name: " + quote(e.Context), "context:", "  cluster: " + quote(n), "  user: " + quote(n)},
	}
}

// lists are the three lists, in the order they are written.
var lists = []struct{ list, field string }{{"clusters", "cluster"}, {"users", "user"}, {"contexts", "context"}}

// names returns the entry name of list for context.
func names(list, context string) string {
	if list == "contexts" {
		return context
	}
	return EntryName(context)
}

// isNazars reports whether entry it of list is exactly nazar's for
// context; with e set, also with e's values (an empty e.Command accepts
// any nazar path).
func isNazars(list string, it *yaml.Node, context string, e *Entries) bool {
	switch list {
	case "clusters":
		if !keysAre(it, []string{"name", "cluster"}) {
			return false
		}
		b := mapping(it, "cluster")
		if !keysAre(b, []string{"server", "certificate-authority-data"}, "tls-server-name", "proxy-url") {
			return false
		}
		pem, err := base64.StdEncoding.DecodeString(scalar(b, "certificate-authority-data"))
		if err != nil {
			return false
		}
		if _, err := cluster.CAHash(pem); err != nil {
			return false
		}
		return e == nil || (scalar(b, "server") == e.Server && bytes.Equal(pem, e.CAPEM) &&
			scalar(b, "tls-server-name") == e.TLSServerName && scalar(b, "proxy-url") == e.ProxyURL)
	case "users":
		if !keysAre(it, []string{"name", "user"}) {
			return false
		}
		cmd, ok := exactEntry(mapping(it, "user"), context)
		return ok && (e == nil || e.Command == "" || cmd == e.Command)
	case "contexts":
		b := mapping(it, "context")
		return keysAre(it, []string{"name", "context"}) && keysAre(b, []string{"cluster", "user"}) &&
			scalar(b, "cluster") == EntryName(context) && scalar(b, "user") == EntryName(context)
	}
	return false
}

// Add returns the change that adds e's three entries to the set: to its
// first file, or a new file at the set's first path when none exists. A
// name already taken anywhere in the set is refused, unless all three are
// there, once each, exactly as nazar writes them for e: ErrSetUp, with a
// Change that names the file only. Of the users: list only the names and
// an entry of nazar's name are read, never another user's credential.
func (s *Set) Add(e Entries) (*Change, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	taken, setUpIn := s.takenBy(e)
	if setUpIn != "" {
		return &Change{Path: setUpIn}, ErrSetUp
	}
	if len(taken) > 0 {
		return nil, fmt.Errorf("the kubeconfig already has %s; nazar never changes an entry it did not write: pick another context name, or remove them (kubectl config delete-context, delete-cluster, delete-user)",
			strings.Join(taken, ", "))
	}
	ch, base, top, err := s.addTarget()
	if err != nil {
		return nil, err
	}
	edits := map[string]listEdit{}
	for list, lines := range e.items() {
		edits[list] = listEdit{add: lines}
	}
	data, err := edit(base, top, edits)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", display.Quote(ch.Path), err)
	}
	ch.Data = data
	return ch, nil
}

// takenBy lists which of e's three names the set has already ("cluster
// "nazar-x""), and, when all three are there once each exactly as nazar
// writes them for e, the file of the context entry.
func (s *Set) takenBy(e Entries) (taken []string, setUpIn string) {
	exact := 0
	for _, l := range lists {
		n := names(l.list, e.Context)
		found := s.findAll(l.list, l.field, n)
		if len(found) > 0 {
			taken = append(taken, l.field+" "+display.Quote(n))
		}
		if len(found) == 1 && isNazars(l.list, found[0].item, e.Context, &e) {
			exact, setUpIn = exact+1, found[0].file.Path
		}
	}
	if exact != len(lists) {
		setUpIn = ""
	}
	return taken, setUpIn
}

// addTarget is where Add writes: the set's first file, or a new one at
// its first path. base is the text to edit and top its top mapping; a new
// or empty file starts as what kubectl writes first.
func (s *Set) addTarget() (ch *Change, base []byte, top *yaml.Node, err error) {
	ch = &Change{}
	switch {
	case len(s.Files) > 0:
		f := s.Files[0]
		ch.Path, ch.Original, top = f.Path, f.Raw, f.doc
	case len(s.paths) > 0:
		ch.Path, ch.New = s.paths[0], true
	default:
		return nil, nil, nil, errors.New("no kubeconfig path")
	}
	base = ch.Original
	if len(bytes.TrimSpace(base)) == 0 {
		base, top = []byte("apiVersion: v1\nkind: Config\n"), nil
	}
	if top == nil {
		if top, err = parse(base); err != nil || top == nil {
			return nil, nil, nil, errors.New("the kubeconfig can't be read again")
		}
	}
	return ch, base, top, nil
}

// IsNazarContext reports whether the set's one context called name is
// exactly the context entry nazar writes for it.
func (s *Set) IsNazarContext(name string) bool {
	found := s.findAll("contexts", "context", name)
	return len(found) == 1 && isNazars("contexts", found[0].item, name, nil)
}

// Remove returns the change that removes nazar's three entries for
// context (nil when the set has none of them) and the kubectl commands
// that remove by hand what nazar leaves: an entry of those names that is
// not exactly nazar's, one defined twice, or entries spread over several
// files. Nothing else is read or changed.
func (s *Set) Remove(context string) (*Change, []string, error) {
	var file *File
	edits := map[string]listEdit{}
	var left []string
	byHand := func(list, n string) {
		left = append(left, "kubectl config "+map[string]string{"clusters": "delete-cluster", "users": "delete-user", "contexts": "delete-context"}[list]+" "+n)
	}
	for _, l := range lists {
		n := names(l.list, context)
		found := s.findAll(l.list, l.field, n)
		switch {
		case len(found) == 0:
		case len(found) == 1 && isNazars(l.list, found[0].item, context, nil) && (file == nil || file == found[0].file):
			file, edits[l.list] = found[0].file, listEdit{remove: found[0].item}
		default:
			byHand(l.list, n)
		}
	}
	if file == nil {
		return nil, left, nil
	}
	ch := &Change{Path: file.Path, Original: file.Raw}
	data, err := edit(file.Raw, file.doc, edits)
	if err != nil {
		for _, l := range lists {
			if edits[l.list].remove != nil {
				byHand(l.list, names(l.list, context))
			}
		}
		sort.Strings(left)
		return nil, left, fmt.Errorf("%s: %v", display.Quote(file.Path), err)
	}
	for _, l := range lists {
		if edits[l.list].remove != nil {
			ch.Removed = append(ch.Removed, l.field+" "+names(l.list, context))
		}
	}
	ch.Data = data
	return ch, left, nil
}

// splice is one edit of the file's lines: lines [at, at+del) replaced by
// text.
type splice struct {
	at, del int
	text    string
}

// listEdit is the edit of one list: the lines of an item to add at its
// end, or the item to remove.
type listEdit struct {
	add    []string
	remove *yaml.Node
}

// edit adds the item (lines, its dash put where the list's items have
// theirs) to, or removes the given item from, each of the three lists of
// the document raw (whose top mapping is top) that edits names, as lines of
// text: every other line stays byte for byte. The result is parsed again
// and must be the document with exactly those items added or removed, or
// nothing is returned.
func edit(raw []byte, top *yaml.Node, edits map[string]listEdit) ([]byte, error) {
	if top.Style&yaml.FlowStyle != 0 {
		return nil, errors.New("the kubeconfig is written in flow style ({…}); nazar edits block style only")
	}
	lines := slices.Collect(bytes.Lines(raw))
	if n := len(lines); n > 0 && !bytes.HasSuffix(lines[n-1], []byte("\n")) {
		// An item may go after the last line (from a security review).
		lines[n-1] = append(append([]byte(nil), lines[n-1]...), '\n')
	}
	var splices []splice
	var tail strings.Builder // lists the file has no key for, added at its end
	for _, l := range lists {
		ed, ok := edits[l.list]
		if !ok {
			continue
		}
		key, v := keyOf(top, l.list)
		var sp splice
		var err error
		switch {
		case ed.remove != nil:
			sp, err = removeSplice(lines, l.list, v, ed.remove)
		case v == nil:
			tail.WriteString(l.list + ":\n" + itemText(0, ed.add...))
			continue
		default:
			sp, err = addSplice(lines, l.list, key, v, ed.add)
		}
		if err != nil {
			return nil, err
		}
		splices = append(splices, sp)
	}
	lines = applySplices(lines, splices)
	if t := tail.String(); t != "" {
		lines = append(lines, slices.Collect(bytes.Lines([]byte(t)))...)
	}
	out := bytes.Join(lines, nil)
	if err := verify(raw, out, edits); err != nil {
		return nil, err
	}
	return out, nil
}

// removeSplice is the splice that takes item it out of list, whose value
// is v.
func removeSplice(lines [][]byte, list string, v, it *yaml.Node) (splice, error) {
	if v == nil || v.Kind != yaml.SequenceNode || v.Style&yaml.FlowStyle != 0 {
		return splice{}, fmt.Errorf("its %s: list is not one nazar can edit", list)
	}
	dash := v.Column - 1
	start := it.Line - 1
	if start < 0 || start >= len(lines) || !isDashLine(lines[start], dash) {
		return splice{}, fmt.Errorf("its %s: list is laid out in a way nazar can't edit", list)
	}
	return splice{at: start, del: blockEnd(lines, maxLine(it)-1, dash) - start}, nil
}

// addSplice is the splice that puts the item add at the end of list, whose
// key and value are key and v.
func addSplice(lines [][]byte, list string, key, v *yaml.Node, add []string) (splice, error) {
	switch {
	case yamlnode.IsNull(v) || (v.Kind == yaml.SequenceNode && v.Style&yaml.FlowStyle != 0 && len(v.Content) == 0):
		// `clusters: null`, `clusters:` or `clusters: []` on the key's own line.
		if key.Column != 1 || v.Line != key.Line {
			return splice{}, fmt.Errorf("its %s: list is laid out in a way nazar can't edit", list)
		}
		return splice{at: key.Line - 1, del: 1, text: list + ":\n" + itemText(0, add...)}, nil
	case v.Kind == yaml.SequenceNode && v.Style&yaml.FlowStyle == 0 && len(v.Content) > 0:
		dash := v.Column - 1
		last := v.Content[len(v.Content)-1]
		return splice{at: blockEnd(lines, maxLine(last)-1, dash), text: itemText(dash, add...)}, nil
	}
	return splice{}, fmt.Errorf("its %s: is not a block list nazar can add to", list)
}

// applySplices makes the splices bottom up, so each one's line numbers
// still hold; at one line the replacement first, then what goes before it.
func applySplices(lines [][]byte, splices []splice) [][]byte {
	sort.SliceStable(splices, func(i, j int) bool {
		if splices[i].at != splices[j].at {
			return splices[i].at > splices[j].at
		}
		return splices[i].del > splices[j].del
	})
	for _, sp := range splices {
		repl := slices.Collect(bytes.Lines([]byte(sp.text)))
		lines = slices.Concat(lines[:sp.at], repl, lines[sp.at+sp.del:])
	}
	return lines
}

// verify checks that out, parsed, is raw with exactly the edit: each list
// gains its added item at its end, or loses exactly its removed item, and
// nothing else differs.
func verify(raw, out []byte, edits map[string]listEdit) error {
	failed := errors.New("the edited kubeconfig does not read back as expected; nothing was written")
	if _, err := parse(out); err != nil {
		return failed
	}
	var before, after map[string]any
	if err := yaml.Unmarshal(raw, &before); err != nil {
		return failed
	}
	if err := yaml.Unmarshal(out, &after); err != nil || after == nil {
		return failed
	}
	if before == nil {
		before = map[string]any{}
	}
	for _, l := range lists {
		ed := edits[l.list]
		old, _ := before[l.list].([]any)
		var want []any
		var ok bool
		switch {
		case ed.add != nil:
			want, ok = withItem(old, ed.add)
		case ed.remove != nil:
			want, ok = withoutItem(old, scalar(ed.remove, "name"))
			// A list emptied reads back as null or as [].
			if s, isList := after[l.list].([]any); isList && len(s) == 0 {
				after[l.list] = nil
			}
		default:
			continue
		}
		if !ok {
			return failed
		}
		before[l.list] = want
	}
	if !reflect.DeepEqual(before, after) {
		return failed
	}
	return nil
}

// withItem is the list old with the item of the lines add at its end, as
// a parsed document has it.
func withItem(old []any, add []string) ([]any, bool) {
	var item []any
	if err := yaml.Unmarshal([]byte(itemText(0, add...)), &item); err != nil || len(item) != 1 {
		return nil, false
	}
	return append(slices.Clone(old), item[0]), true
}

// withoutItem is the list old without its one item called name, nil when
// that leaves nothing; false when old has not exactly one.
func withoutItem(old []any, name string) ([]any, bool) {
	var keep []any
	for _, it := range old {
		if m, _ := it.(map[string]any); m == nil || m["name"] != name {
			keep = append(keep, it)
		}
	}
	return keep, len(keep) == len(old)-1
}

// keyOf is the key and value nodes of key in the top mapping, or nil.
func keyOf(top *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	if i := yamlnode.Index(top, key); i >= 0 {
		return top.Content[i], top.Content[i+1]
	}
	return nil, nil
}

func indent(l []byte) (int, bool) {
	n := 0
	for n < len(l) && l[n] == ' ' {
		n++
	}
	rest := bytes.TrimRight(l[n:], " \t\r\n")
	return n, len(rest) == 0
}

// isDashLine reports whether l is a list item's first line, its dash at
// column dash.
func isDashLine(l []byte, dash int) bool {
	n, blank := indent(l)
	return !blank && n == dash && l[n] == '-'
}

// blockEnd is the index of the first line after the item whose last node
// starts on line last (0-based), its dash at column dash: the lines
// indented past the dash belong to it (a block scalar's text, comments),
// blank lines too when more of it follows.
func blockEnd(lines [][]byte, last, dash int) int {
	end := last + 1
	for j := end; j < len(lines); j++ {
		n, blank := indent(lines[j])
		if blank {
			continue
		}
		if n <= dash {
			break
		}
		end = j + 1
	}
	return end
}

// maxLine is the last line any node under n starts on.
func maxLine(n *yaml.Node) int {
	m := n.Line
	for _, c := range n.Content {
		if l := maxLine(c); l > m {
			m = l
		}
	}
	return m
}

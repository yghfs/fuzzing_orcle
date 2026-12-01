// Variable-length syzkaller program generator for the fresh-mount experiment.
//
// Differences from experiments/ext4-counter-trace/syzgen:
//   - program length is sampled per program instead of forced to an exact
//     budget, so no independent_fill padding exists;
//   - the syscall allowlist comes from config/syscalls.json and is much wider
//     than the 21 namespace/data calls of the counter-trace experiment;
//   - an optional splice corpus is passed to prog.Mutate, so the splice
//     operator (200/460 of the mutation weight) is live;
//   - metadata records only real provenance: generated vs mutated calls.
package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/google/syzkaller/pkg/csource"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

// The same three seed programs the counter-trace experiment uses. They are not
// emitted as programs; they feed BuildChoiceTable, which is how syzkaller
// itself biases generation from a seed corpus, and they are copied into the
// campaign corpus so mutation starts from a namespace-valid parent. Without
// them a freshly mounted image only attracts read/open programs, and the EFI
// formula gate never opens.
//
//go:embed seeds/namespace.syz
var namespaceSeed []byte

//go:embed seeds/shared-contention.syz
var sharedContentionSeed []byte

//go:embed seeds/file-state.syz
var fileStateSeed []byte

// A fourth prior covers the inode-attribute and xattr paths. Without it the
// choice table only ever grows namespace programs, so the exits inside
// ext4_setattr and the xattr helpers are never reached -- 37 of the 40
// checkable exits that share a function with a checker hook stayed unproposed
// for the whole 3-hour run on 2026-11-29.
//
//go:embed seeds/inode-attr.syz
var inodeAttrSeed []byte

// A fifth prior covers the ioctl-side error paths. Without it the choice table
// never selects the EXT4_IOC_* / FS_IOC_* commands even though the allowlist
// admits them: BuildChoiceTable is biased by the seed corpus, and none of the
// other four seeds contains an ioctl. The 2026-11-30 run of 30 executions
// generated zero ioctl calls for exactly this reason.
//
//go:embed seeds/ioctl.syz
var ioctlSeed []byte

type syscallConfig struct {
	Schema   int                 `json:"schema"`
	Target   string              `json:"target"`
	Groups   map[string][]string `json:"groups"`
	Mutating []string            `json:"mutating"`
	Gate     []string            `json:"gate"`
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func serializedCalls(p *prog.Prog) []string {
	text := strings.TrimSpace(string(p.Serialize()))
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum[:])
}

// sampleLength returns the number of calls a program should contain. syzkaller
// itself only knows an upper bound; the fuzzer's corpus programs are shorter
// because mutation removes calls. Geometric mode reproduces that bias toward
// short programs, uniform mode keeps every length in the range equally likely.
func sampleLength(r *rand.Rand, mode string, low, high int) int {
	if low >= high {
		return low
	}
	switch mode {
	case "fixed":
		return high
	case "geometric":
		u := r.Float64()
		return low + int(float64(high-low)*math.Pow(u, 2))
	default:
		return low + r.Intn(high-low+1)
	}
}

// seedPrograms parses the embedded seed programs against this target and
// rejects any seed that leaves the allowlist, so a stale seed cannot smuggle a
// syscall into a program the runtime does not understand.
func seedPrograms(target *prog.Target, enabled map[*prog.Syscall]bool) []*prog.Prog {
	var built []*prog.Prog
	for _, data := range [][]byte{namespaceSeed, sharedContentionSeed, fileStateSeed, inodeAttrSeed, ioctlSeed} {
		p, err := target.Deserialize(data, prog.Strict)
		must(err)
		for _, call := range p.Calls {
			if !enabled[call.Meta] {
				must(fmt.Errorf("seed call outside allowlist: %s", call.Meta.Name))
			}
		}
		built = append(built, p)
	}
	return built
}

func loadCorpus(target *prog.Target, enabled map[*prog.Syscall]bool, dir string, limit int) []*prog.Prog {
	if dir == "" || limit <= 0 {
		return nil
	}
	var paths []string
	entries, err := os.ReadDir(dir)
	must(err)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".syz") {
			continue
		}
		paths = append(paths, filepath.Join(dir, entry.Name()))
	}
	sort.Strings(paths)
	if len(paths) > limit {
		// Evenly spread the retained subset over the sorted corpus so splice
		// does not only see the oldest programs.
		kept := make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			kept = append(kept, paths[i*len(paths)/limit])
		}
		paths = kept
	}
	var corpus []*prog.Prog
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		p, err := target.Deserialize(data, prog.Strict)
		if err != nil {
			continue
		}
		inside := true
		for _, call := range p.Calls {
			if !enabled[call.Meta] {
				inside = false
				break
			}
		}
		if inside && len(p.Calls) > 0 {
			corpus = append(corpus, p)
		}
	}
	return corpus
}

func main() {
	seed := flag.Int64("seed", 1, "generation/mutation seed")
	out := flag.String("out", "", "output directory")
	minCalls := flag.Int("min-calls", 3, "minimum calls per program")
	maxCalls := flag.Int("max-calls", 24, "maximum calls per program")
	lengthMode := flag.String("length-mode", "uniform", "uniform, geometric, or fixed")
	configPath := flag.String("config", "", "syscall allowlist JSON")
	mutate := flag.String("mutate", "", "optional parent .syz program")
	exact := flag.Bool("exact", false,
		"compile the -mutate program verbatim (no trimming, no prog.Mutate), so a "+
			"hand-written seed runs as written. tests/probe-site.py uses this to answer "+
			"\"does this seed reach site N\" without the generator changing it first")
	spliceDir := flag.String("splice-dir", "", "optional corpus directory of .syz programs for splice")
	spliceLimit := flag.Int("splice-limit", 32, "maximum programs read from the splice corpus")
	requireMutating := flag.Bool("require-mutating", true, "require at least one namespace/inode mutating call")
	requireGate := flag.Bool("require-gate", true, "require at least one call from config.gate (emits an ext4 counter formula)")
	flag.Parse()

	if *out == "" || *configPath == "" {
		must(fmt.Errorf("-out and -config are required"))
	}
	if *minCalls < 1 || *maxCalls > 256 || *minCalls > *maxCalls {
		must(fmt.Errorf("need 1 <= min-calls <= max-calls <= 256"))
	}
	if *lengthMode != "uniform" && *lengthMode != "geometric" && *lengthMode != "fixed" {
		must(fmt.Errorf("unknown length mode %s", *lengthMode))
	}

	raw, err := os.ReadFile(*configPath)
	must(err)
	var config syscallConfig
	must(json.Unmarshal(raw, &config))
	if config.Schema != 1 || len(config.Groups) == 0 {
		must(fmt.Errorf("unsupported syscall config"))
	}
	var names []string
	seen := map[string]bool{}
	for _, group := range sortedKeys(config.Groups) {
		for _, name := range config.Groups[group] {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	mutating := map[string]bool{}
	for _, name := range config.Mutating {
		if !seen[name] {
			must(fmt.Errorf("mutating call outside allowlist: %s", name))
		}
		mutating[name] = true
	}
	gate := map[string]bool{}
	for _, name := range config.Gate {
		if !seen[name] {
			must(fmt.Errorf("gate call outside allowlist: %s", name))
		}
		gate[name] = true
	}
	if *requireGate && len(gate) == 0 {
		must(fmt.Errorf("require-gate needs a non-empty config gate list"))
	}

	target, err := prog.GetTarget("linux", "amd64")
	must(err)
	enabled := make(map[*prog.Syscall]bool)
	for _, name := range names {
		call := target.SyscallMap[name]
		if call == nil {
			must(fmt.Errorf("missing exact syscall %s", name))
		}
		enabled[call] = true
	}
	usable, disabled := target.TransitivelyEnabledCalls(enabled)
	if len(disabled) != 0 {
		var list []string
		for call, reason := range disabled {
			list = append(list, fmt.Sprintf("%s:%s", call.Name, reason))
		}
		sort.Strings(list)
		must(fmt.Errorf("disabled exact calls: %v", list))
	}
	seeds := seedPrograms(target, enabled)
	ct := target.BuildChoiceTable(seeds, usable)
	corpus := loadCorpus(target, enabled, *spliceDir, *spliceLimit)

	var inputData []byte
	var parentLines []string
	if *mutate != "" {
		inputData, err = os.ReadFile(*mutate)
		must(err)
		parent, decodeErr := target.Deserialize(inputData, prog.Strict)
		must(decodeErr)
		for _, call := range parent.Calls {
			if !enabled[call.Meta] {
				must(fmt.Errorf("input call outside allowlist: %s", call.Meta.Name))
			}
		}
		parentLines = serializedCalls(parent)
	}

	var p *prog.Prog
	var data, src []byte
	var lastErr error
	method := "Generate"
	attempts := 0
	acceptedAttempt := 0
	sampled := 0
	spliceUsed := len(corpus)
	build := func(mutatingParent bool, baseSeed int64) bool {
		for attempt := 0; attempt < 64; attempt++ {
			attempts++
			sourceSeed := baseSeed + int64(attempt)*7919
			wanted := sampleLength(rand.New(rand.NewSource(sourceSeed+104729)), *lengthMode, *minCalls, *maxCalls)
			sampled = wanted
			if mutatingParent {
				var decodeErr error
				p, decodeErr = target.Deserialize(inputData, prog.Strict)
				if decodeErr != nil {
					lastErr = decodeErr
					return false
				}
				if *exact {
					// Verbatim mode: the caller wrote this program on purpose.
					// Trimming or mutating it would answer a different question
					// than the one asked, so skip both and let the length check
					// below accept it as-is.
					wanted = len(p.Calls)
					sampled = wanted
					sourceSeed = baseSeed
				} else {
					// Trim the parent to the sampled length before mutating: a seed
					// program is longer than the budget, and keeping its tail would
					// pin every mutated program at max-calls. prog.Mutate takes
					// ncalls as an upper bound, so this also makes removal real.
					for len(p.Calls) > wanted {
						p.RemoveCall(len(p.Calls) - 1)
					}
					p.Mutate(rand.NewSource(sourceSeed), wanted, ct, nil, corpus)
				}
			} else {
				p = target.Generate(rand.NewSource(sourceSeed), wanted, ct)
			}
			if len(p.Calls) < *minCalls || len(p.Calls) > *maxCalls {
				lastErr = fmt.Errorf("program length %d outside [%d,%d]", len(p.Calls), *minCalls, *maxCalls)
				continue
			}
			data = p.Serialize()
			if _, lastErr = target.Deserialize(data, prog.Strict); lastErr != nil {
				continue
			}
			hasMutating := false
			hasGate := false
			inside := true
			for _, call := range p.Calls {
				if !enabled[call.Meta] {
					inside = false
					break
				}
				hasMutating = hasMutating || mutating[call.Meta.Name]
				hasGate = hasGate || gate[call.Meta.Name]
			}
			if !inside {
				lastErr = fmt.Errorf("generated call outside allowlist")
				continue
			}
			if *requireMutating && !hasMutating {
				lastErr = fmt.Errorf("generated program has no mutating syscall")
				continue
			}
			if *requireGate && !hasGate {
				lastErr = fmt.Errorf("generated program has no gate syscall")
				continue
			}
			src, lastErr = csource.Write(p, csource.Options{Procs: 1, Slowdown: 1, HandleSegv: true, Trace: true, CallComments: true})
			if lastErr == nil {
				acceptedAttempt = attempts
				return true
			}
		}
		return false
	}

	mutatingParent := *mutate != ""
	ok := build(mutatingParent, *seed)
	if !ok && mutatingParent {
		// A malformed mutation must not stop a campaign; keep the parent in
		// metadata but emit a fresh valid program for this slot.
		//
		// Say why on stderr. Silently substituting a random program makes a
		// broken seed look like a working one: the caller gets a valid .syz
		// file, the exit status is 0, and only the call list reveals that the
		// seed never ran. That cost one debugging round on 2026-12-01, when
		// the GROUP_ADD seed kept falling back with no explanation.
		fmt.Fprintf(os.Stderr, "seed %s could not be compiled, falling back to a generated program: %v\n",
			*mutate, lastErr)
		method = "GenerateFallback"
		ok = build(false, *seed+1000000)
	}
	if !ok {
		must(lastErr)
	}
	if mutatingParent && method == "Generate" {
		method = "Mutate"
	}

	finalLines := serializedCalls(p)
	usedParent := mutatingParent && method != "GenerateFallback"
	calls := make([]map[string]any, 0, len(p.Calls))
	origins := make([]string, 0, len(p.Calls))
	retained := 0
	for index, call := range p.Calls {
		origin := "fresh_generate"
		if usedParent {
			if index < len(parentLines) && finalLines[index] == parentLines[index] {
				origin = "parent_retained"
				retained++
			} else {
				origin = "mutation"
			}
		}
		origins = append(origins, origin)
		calls = append(calls, map[string]any{"index": index, "name": call.Meta.Name,
			"native_name": call.Meta.CallName, "nr": call.Meta.NR, "origin": origin})
	}
	must(os.MkdirAll(*out, 0755))
	must(os.WriteFile(filepath.Join(*out, "program.syz"), data, 0644))
	must(os.WriteFile(filepath.Join(*out, "original.c"), src, 0644))
	meta, err := json.MarshalIndent(map[string]any{
		"schema": 2, "seed": *seed, "method": method, "target": "linux/amd64",
		"attempts": attempts, "accepted_attempt": acceptedAttempt,
		"length_mode": *lengthMode, "min_calls": *minCalls, "max_calls": *maxCalls,
		"sampled_calls": sampled, "call_count": len(p.Calls),
		"require_mutating": *requireMutating,
		"require_gate":     *requireGate,
		"gate":             config.Gate,
		"has_gate_call":    hasGateCall(p, gate),
		"seed_corpus_size": len(seeds),
		"provenance_error": 0,
		"allowlist_sha256": digest(raw), "allowlist_groups": config.Groups,
		"allowlist": names, "mutating": config.Mutating,
		"parent": map[string]any{
			"path":     *mutate,
			"sha256":   digestOrNil(inputData),
			"calls":    len(parentLines),
			"retained": retained,
		},
		"splice_corpus_size": spliceUsed, "call_origins": origins, "calls": calls,
	}, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(*out, "program.json"), append(meta, '\n'), 0644))
}

func hasGateCall(p *prog.Prog, gate map[string]bool) bool {
	for _, call := range p.Calls {
		if gate[call.Meta.Name] {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func digestOrNil(data []byte) any {
	if data == nil {
		return nil
	}
	return digest(data)
}

package scanners

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
)

// InputMount is where an input target's file or folder is mounted, read-only ({in}).
const InputMount = "/in"

// providerEgress gives a scanner that must reach a provider's API (a cloud account, an identity provider, a SaaS,
// a cluster's API server) exactly that and nothing else: a docker network of its own with no route out
// (--internal), and Securenetes' egress proxy on it allowing only the host:port pairs in allow. It returns the
// scanner's docker arguments, a stop function that removes the proxy and the network, and a report of where the
// scanner went.
func (p *Plan) providerEgress(ctx context.Context, work string, allow []string) (args []string, stop func(), report func() string, err error) {
	allow = append([]string(nil), allow...)
	sort.Strings(allow)
	for _, a := range allow {
		if !egressRe.MatchString(a) {
			return nil, nil, nil, fmt.Errorf("egress %q is not host:port", a)
		}
	}
	netName := "sn-egress-net-" + randName()[len("sn-"):]
	if out, err := exec.CommandContext(ctx, p.Docker[0], append(p.Docker[1:], "network", "create", "--internal",
		"--label", "securenetes.io/scan=1", netName)...).CombinedOutput(); err != nil {
		return nil, nil, nil, fmt.Errorf("the scanner's own network could not be made: %s", clean(string(out), 200))
	}
	removeNet := func() {
		_ = exec.Command(p.Docker[0], append(p.Docker[1:], "network", "rm", netName)...).Run()
	}
	q := *p
	q.Net = netName
	e, err := q.startEgress(ctx, work, allow)
	if err != nil {
		removeNet()
		return nil, nil, nil, err
	}
	proxy := "http://" + e.alias + ":3128"
	args = []string{"--network", netName}
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		args = append(args, "-e", k+"="+proxy)
	}
	args = append(args, "-e", "NO_PROXY=localhost,127.0.0.1", "-e", "no_proxy=localhost,127.0.0.1")
	stop = func() {
		e.stop() // the proxy leaves the network first, so the network can go
		removeNet()
	}
	return args, stop, e.report, nil
}

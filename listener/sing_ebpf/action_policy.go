//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"

	E "github.com/metacubex/sing/common/exceptions"
)

// validateActionPolicyScope keeps data-plane-specific mapping decisions in
// the adapter. These fields have no corresponding map in the selected eBPF
// paths, so silently passing them to sing-ebpf would turn a caller mistake
// into an ignored policy.
func validateActionPolicyScope(policy commonEBPF.ActionPolicy) error {
	if len(policy.Local.SourceCIDR) > 0 || len(policy.Local.SourceMAC) > 0 {
		return E.New("local eBPF action policy does not support source CIDR or MAC decisions")
	}
	if len(policy.Shared.UID) > 0 {
		return E.New("shared eBPF action policy does not support UID decisions")
	}
	return nil
}

// Fake-ip and bypass-exclude prefixes may share an address family: the current
// sing-ebpf backend compiles every DecisionIntercept CIDR into the force LPM
// trie (CompiledPolicy.localForce), so multiple force-intercept prefixes are
// supported. An older backend had a single slot per family, which is why this
// tree used to reject the combination; that check is no longer needed.

// eBPFPrivateDestinationPrefixes mirrors the data-plane safety/private ranges
// as final pass decisions. The eBPF library receives only these decisions; it
// does not interpret them as a private-address policy.
var eBPFPrivateDestinationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func (i *Inbound) compileActionPolicy() (commonEBPF.CompiledPolicy, error) {
	policy := commonEBPF.ActionPolicy{
		Local: commonEBPF.ActionScope{
			Default: commonEBPF.DecisionIntercept,
		},
		Shared: commonEBPF.ActionScope{
			Default: sharedSourceDefault(len(i.sharedOptions.IncludeSourceCIDR), len(i.sharedIncludeMAC)),
		},
	}
	if i.localPolicy.IncludeUIDConfigured {
		policy.Local.Default = commonEBPF.DecisionPass
		for _, uid := range i.localPolicy.IncludeUID {
			policy.Local.UID = append(policy.Local.UID, commonEBPF.UIDDecision{
				Start: uid.Start, End: uid.End, Action: commonEBPF.DecisionIntercept,
			})
		}
	}
	for _, uid := range i.localPolicy.ExcludeUID {
		policy.Local.UID = append(policy.Local.UID, commonEBPF.UIDDecision{
			Start: uid.Start, End: uid.End, Action: commonEBPF.DecisionPass,
		})
	}
	if i.localPolicy.BypassPrivateAddress {
		for _, prefix := range eBPFPrivateDestinationPrefixes {
			policy.Local.DestinationCIDR = append(policy.Local.DestinationCIDR, commonEBPF.CIDRDecision{
				Prefix: prefix, Action: commonEBPF.DecisionPass,
			})
		}
	}
	for _, prefix := range i.localBypassExclude {
		policy.Local.DestinationCIDR = append(policy.Local.DestinationCIDR, commonEBPF.CIDRDecision{
			Prefix: prefix, Action: commonEBPF.DecisionIntercept,
		})
	}
	if i.fakeIPIPv4Prefix.IsValid() {
		policy.Local.DestinationCIDR = append(policy.Local.DestinationCIDR, commonEBPF.CIDRDecision{
			Prefix: i.fakeIPIPv4Prefix, Action: commonEBPF.DecisionIntercept,
		})
	}
	if i.fakeIPIPv6Prefix.IsValid() {
		policy.Local.DestinationCIDR = append(policy.Local.DestinationCIDR, commonEBPF.CIDRDecision{
			Prefix: i.fakeIPIPv6Prefix, Action: commonEBPF.DecisionIntercept,
		})
	}
	appendPortDecisions(&policy.Local, i.localBypassPort, i.localDNSMode, i.enableTCP, i.enableUDP)

	for _, prefix := range i.sharedOptions.IncludeSourceCIDR {
		policy.Shared.SourceCIDR = append(policy.Shared.SourceCIDR, commonEBPF.CIDRDecision{
			Prefix: prefix, Action: commonEBPF.DecisionIntercept,
		})
	}
	for _, prefix := range i.sharedOptions.ExcludeSourceCIDR {
		policy.Shared.SourceCIDR = append(policy.Shared.SourceCIDR, commonEBPF.CIDRDecision{
			Prefix: prefix, Action: commonEBPF.DecisionPass,
		})
	}
	for _, address := range i.sharedIncludeMAC {
		policy.Shared.SourceMAC = append(policy.Shared.SourceMAC, commonEBPF.MACDecision{
			Address: address, Action: commonEBPF.DecisionIntercept,
		})
	}
	for _, address := range i.sharedExcludeMAC {
		policy.Shared.SourceMAC = append(policy.Shared.SourceMAC, commonEBPF.MACDecision{
			Address: address, Action: commonEBPF.DecisionPass,
		})
	}
	if i.sharedBypassPrivate {
		for _, prefix := range eBPFPrivateDestinationPrefixes {
			policy.Shared.DestinationCIDR = append(policy.Shared.DestinationCIDR, commonEBPF.CIDRDecision{
				Prefix: prefix, Action: commonEBPF.DecisionPass,
			})
		}
	}
	for _, prefix := range i.sharedBypassExclude {
		policy.Shared.DestinationCIDR = append(policy.Shared.DestinationCIDR, commonEBPF.CIDRDecision{
			Prefix: prefix, Action: commonEBPF.DecisionIntercept,
		})
	}
	if i.fakeIPIPv4Prefix.IsValid() {
		policy.Shared.DestinationCIDR = append(policy.Shared.DestinationCIDR, commonEBPF.CIDRDecision{
			Prefix: i.fakeIPIPv4Prefix, Action: commonEBPF.DecisionIntercept,
		})
	}
	if i.fakeIPIPv6Prefix.IsValid() {
		policy.Shared.DestinationCIDR = append(policy.Shared.DestinationCIDR, commonEBPF.CIDRDecision{
			Prefix: i.fakeIPIPv6Prefix, Action: commonEBPF.DecisionIntercept,
		})
	}
	appendPortDecisions(&policy.Shared, i.sharedBypassPort, i.sharedDNSMode, i.enableTCP, i.enableUDP)
	if err := validateActionPolicyScope(policy); err != nil {
		return commonEBPF.CompiledPolicy{}, err
	}
	return commonEBPF.CompileActionPolicy(policy)
}

// sharedSourceDefault picks the shared-scope default when no source decision
// matches: with an include-source-cidr / include-mac-address policy the
// default is pass (only the listed sources are intercepted); otherwise
// everything on the shared plane is intercepted.
func sharedSourceDefault(includeCIDRs, includeMACs int) commonEBPF.Decision {
	if includeCIDRs > 0 || includeMACs > 0 {
		return commonEBPF.DecisionPass
	}
	return commonEBPF.DecisionIntercept
}

func appendPortDecisions(scope *commonEBPF.ActionScope, bypass []PortRange, dnsMode string, enableTCP, enableUDP bool) {
	for _, portRange := range bypass {
		for port := portRange.Start; port <= portRange.End; port++ {
			if port == 53 && dnsMode != dnsModeOff {
				continue
			}
			if enableTCP {
				scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{
					Protocol: commonEBPF.ProtocolTCP, Port: port, Action: commonEBPF.DecisionPass,
				})
			}
			if enableUDP {
				scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{
					Protocol: commonEBPF.ProtocolUDP, Port: port, Action: commonEBPF.DecisionPass,
				})
			}
			if port == portRange.End {
				break
			}
		}
	}
	// hijack, respect_policy and respect_bypass all need port 53 delivered to
	// the core; the mode only changes how the core answers (forced local
	// resolver vs nameserver-policy). Without an intercept port decision the
	// kernel keeps evaluating bypass CIDRs, so a bypass-rule-set covering the
	// upstream DNS address (for example CN_IP and 223.5.5.5) would pass the
	// query in kernel before it ever reaches the DNS pipeline and no fake-ip
	// would be allocated. Only off passes port 53 in kernel.
	// The three DNS modes differ in where port 53 lands relative to selectors:
	//   - hijack force-delivers 53 to the core even for an exclude-uid process
	//     (its later connections still bypass in kernel). Fake-ip and
	//     nameserver policy both need the query in the core, so selectors must
	//     not be allowed to keep it out.
	//   - respect_policy / respect_bypass run selectors first: an excluded UID
	//     keeps its queries out of the DNS pipeline (real IP, no fake-ip) and
	//     its connections bypass in kernel.
	//   - off passes 53 in kernel.
	// In every intercepting mode the intercept still precedes bypass CIDRs, so
	// a bypass-rule-set covering a domestic DNS address does not pass the query
	// (issue #45).
	if dnsMode == dnsModeOff {
		if enableTCP {
			scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolTCP, Port: 53, Action: commonEBPF.DecisionPass})
		}
		if enableUDP {
			scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolUDP, Port: 53, Action: commonEBPF.DecisionPass})
		}
	} else {
		afterSelectors := dnsMode != dnsModeHijack
		if enableTCP {
			scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolTCP, Port: 53, Action: commonEBPF.DecisionIntercept, AfterSelectors: afterSelectors})
		}
		if enableUDP {
			scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolUDP, Port: 53, Action: commonEBPF.DecisionIntercept, AfterSelectors: afterSelectors})
		}
	}
}

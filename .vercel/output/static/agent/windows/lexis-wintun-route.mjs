/** Plan and restore Windows IPv4 routes for a Wintun adapter.
 * This produces command lists for dry-run / simulation only.
 * applyWintunRoutePlan never executes netsh or route on this host.
 */
export function planWintunRoutes({
  adapterName = "lexis",
  adapterAddr = "10.7.0.2",
  prefixLength = 24,
  gateway = "10.7.0.1",
  ifIndex = 0,
  peerAddrs = [],
  originalGateway = "192.168.1.1",
  originalIfIndex = 0,
} = {}) {
  const mask = prefixLength === 24 ? "255.255.255.0" : prefixLength === 32 ? "255.255.255.255" : "255.255.255.0";
  const take = [
    `netsh interface ipv4 set address name="${adapterName}" source=static addr=${adapterAddr} mask=${mask} gateway=${gateway}`,
  ];
  if (ifIndex) take.push(`route add 0.0.0.0 mask 0.0.0.0 ${gateway} metric 5 if ${Number(ifIndex)}`);
  else take.push(`route add 0.0.0.0 mask 0.0.0.0 ${gateway} metric 5`);
  const bypass = ["127.0.0.0/8"];
  for (const peer of peerAddrs || []) {
    bypass.push(peer);
    if (originalIfIndex) take.push(`route add ${peer} mask 255.255.255.255 ${originalGateway} metric 1 if ${Number(originalIfIndex)}`);
    else take.push(`route add ${peer} mask 255.255.255.255 ${originalGateway} metric 1`);
  }
  const restore = [...take].reverse().map((cmd) => {
    if (cmd.startsWith("route add ")) return cmd.replace("route add ", "route delete ");
    if (cmd.startsWith("netsh interface ipv4 set address")) {
      return `netsh interface ipv4 delete address name="${adapterName}" addr=${adapterAddr}`;
    }
    return cmd;
  });
  return {
    adapterName,
    adapterAddr,
    gateway,
    bypass,
    take,
    restore,
    execute: false,
    status: "plan-only",
  };
}

export function formatRouteCommands(plan) {
  return { take: [...(plan?.take || [])], restore: [...(plan?.restore || [])] };
}

export function applyWintunRoutePlan(plan, { execute = false, platform = process.platform } = {}) {
  const commands = formatRouteCommands(plan);
  if (execute) {
    return {
      applied: false,
      execute: false,
      refused: true,
      reason: "route rewrite execution is NOT_IMPLEMENTED; this host will not run netsh or route even when execute=true",
      platform,
      commands,
    };
  }
  return {
    applied: false,
    execute: false,
    refused: false,
    dryRun: true,
    reason: "dry-run only; system route takeover execution is NOT_IMPLEMENTED",
    platform,
    commands,
  };
}

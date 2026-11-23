package lexis

/**
 * Capture-mode and package-rule contract. No Android framework types so it can
 * be checked independently of a device. Capture lists are not compiled from
 * package action rules. Excluding Termux is not protect().
 */
object LexisCaptureConfig {
    const val DEFAULT_EXTERNAL_AGENT = "com.termux"
    val MODES = setOf("all", "allow", "disallow")
    val ACTIONS = setOf("direct", "bypass", "reject", "proxy")
    private val PKG = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+\$")

    data class PackageRule(val name: String, val action: String)
    data class Topology(
        val agentInVpnProcess: Boolean,
        val agentPackage: String,
        val packetBridge: String = "127.0.0.1:17891",
        val termuxExcludeSubstitutesProtect: Boolean = false
    )
    data class BuilderLists(
        val allowedApplications: List<String> = emptyList(),
        val disallowedApplications: List<String> = emptyList()
    )
    data class Decision(
        val ok: Boolean,
        val mode: String,
        val capturePackages: List<String>,
        val packageRules: List<PackageRule>,
        val builder: BuilderLists,
        val topology: Topology,
        val reasons: List<String>
    )

    fun normPkg(value: String?): String {
        val text = value?.trim().orEmpty()
        return if (PKG.matches(text)) text else ""
    }

    fun evaluate(
        capture: String?,
        capturePackages: List<String>?,
        packageRules: List<PackageRule>?,
        agentInVpnProcess: Boolean,
        agentPackage: String?,
        installedPackages: Set<String>? = null
    ): Decision {
        val reasons = mutableListOf<String>()
        val mode = if (capture.isNullOrBlank()) "disallow" else capture
        if (mode !in MODES) reasons.add("android.capture must be one of all|allow|disallow")
        val agent = normPkg(agentPackage).ifEmpty { DEFAULT_EXTERNAL_AGENT }
        val topology = Topology(agentInVpnProcess = agentInVpnProcess, agentPackage = agent)
        val pkgs = linkedSetOf<String>()
        for (item in capturePackages.orEmpty()) {
            val n = normPkg(item)
            if (n.isEmpty()) reasons.add("invalid capturePackages: $item") else pkgs.add(n)
        }
        val rules = mutableListOf<PackageRule>()
        for (rule in packageRules.orEmpty()) {
            val n = normPkg(rule.name)
            if (n.isEmpty() || rule.action !in ACTIONS) reasons.add("invalid android.packages rule: $rule")
            else rules.add(PackageRule(n, rule.action))
        }
        if (mode == "allow" && pkgs.isEmpty()) reasons.add("android.capture=allow requires a non-empty capturePackages list")
        if (mode == "all" && pkgs.isNotEmpty()) reasons.add("android.capture=all cannot also carry capturePackages")
        if (mode == "all" && !agentInVpnProcess) {
            reasons.add("android.capture=all with an external agent is refused: the VPN process cannot protect the agent's sockets, and all-mode must not secretly exclude the agent package")
        }
        if ((mode == "allow" || mode == "disallow") && !agentInVpnProcess) {
            if (mode == "allow" && pkgs.contains(agent)) {
                reasons.add("android.capture=allow lists the external agent package $agent; that would capture the agent's outer path and loop")
            }
            if (mode == "disallow" && !pkgs.contains(agent)) {
                reasons.add("android.capture=disallow with an external agent must explicitly list $agent in capturePackages; it is not a protect() substitute")
            }
        }
        if (installedPackages != null) {
            val missing = pkgs.filter { it !in installedPackages }
            if (missing.isNotEmpty()) {
                reasons.add("capturePackages not installed, refusing rather than skipping or switching to all: ${missing.joinToString(",")}")
            }
        }
        val ok = reasons.isEmpty()
        val builder = when {
            !ok -> BuilderLists()
            mode == "allow" -> BuilderLists(allowedApplications = pkgs.toList())
            mode == "disallow" -> BuilderLists(disallowedApplications = pkgs.toList())
            else -> BuilderLists()
        }
        return Decision(ok, if (mode in MODES) mode else "invalid", pkgs.toList(), rules, builder, topology, reasons)
    }
}

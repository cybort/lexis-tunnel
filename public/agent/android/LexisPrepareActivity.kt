package lexis

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle

/**
 * Runs VpnService.prepare and starts the service only after a granted result.
 * This activity is not invoked by host tests and must not be used here to pop
 * a system VPN consent or to start a real VPN.
 */
class LexisPrepareActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            startActivityForResult(prepare, REQ_PREPARE)
        } else {
            onPrepareGranted()
        }
    }

    @Deprecated("Use Activity Result APIs on newer toolchains; kept for minSdk 29")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQ_PREPARE) return
        if (resultCode == RESULT_OK) onPrepareGranted()
        else finish()
    }

    private fun onPrepareGranted() {
        val start = Intent(this, LexisVpnService::class.java)
        intent.extras?.let { start.putExtras(it) }
        start.action = LexisVpnService.ACTION_START
        if (android.os.Build.VERSION.SDK_INT >= 26) startForegroundService(start)
        else startService(start)
        finish()
    }

    companion object {
        const val REQ_PREPARE = 17
    }
}

package com.onewifi.privateapp

import android.app.Activity
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private enum class AppMode { HOME, REMOTE }

class MainActivity : ComponentActivity() {
    private var permissionGranted by mutableStateOf(false)
    private var permissionMessage by mutableStateOf(
        "VPN permission has not been requested on this phone."
    )

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            permissionGranted = result.resultCode == Activity.RESULT_OK &&
                VpnService.prepare(this) == null
            permissionMessage = if (permissionGranted) {
                "Android VPN permission granted. No VPN tunnel is running yet."
            } else {
                "VPN permission was not granted. No connection has been started."
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        permissionGranted = VpnService.prepare(this) == null
        if (permissionGranted) {
            permissionMessage = "VPN permission is already granted. No tunnel is running yet."
        }
        setContent {
            MaterialTheme {
                OnewifiScreen(
                    permissionGranted = permissionGranted,
                    permissionMessage = permissionMessage,
                    onRequestVpnPermission = ::requestVpnPermission
                )
            }
        }
    }

    private fun requestVpnPermission() {
        val consentIntent = VpnService.prepare(this)
        if (consentIntent == null) {
            permissionGranted = true
            permissionMessage = "VPN permission is already granted. Secure tunnel provisioning is not configured yet."
        } else {
            vpnPermissionLauncher.launch(consentIntent)
        }
    }
}

@Composable
private fun OnewifiScreen(
    permissionGranted: Boolean,
    permissionMessage: String,
    onRequestVpnPermission: () -> Unit
) {
    var mode by remember { mutableStateOf(AppMode.HOME) }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(22.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Text(
                text = "ONEWIFI",
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary
            )
            Text(
                text = "Private",
                fontSize = 30.sp,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "One connection. Wherever life takes you.",
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                if (mode == AppMode.HOME) {
                    Button(onClick = { mode = AppMode.HOME }) { Text("Home mode") }
                } else {
                    OutlinedButton(onClick = { mode = AppMode.HOME }) { Text("Home mode") }
                }
                if (mode == AppMode.REMOTE) {
                    Button(onClick = { mode = AppMode.REMOTE }) { Text("Remote mode") }
                } else {
                    OutlinedButton(onClick = { mode = AppMode.REMOTE }) { Text("Remote mode") }
                }
            }

            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surfaceVariant
                )
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = if (permissionGranted) "Permission granted · Tunnel inactive"
                        else "Gateway not connected",
                        fontWeight = FontWeight.Bold,
                        fontSize = 18.sp
                    )
                    Text(
                        text = "This is the Android foundation build. It does not yet share this phone's internet or connect remote devices."
                    )
                }
            }

            if (mode == AppMode.HOME) {
                Text("Home gateway setup", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                StepCard("1. Stay on home WiFi", "Keep this Android phone connected to your home router and power.")
                StepCard("2. Allow VPN permission", "Android requires your approval before an app can create a VPN connection.")
                StepCard("3. Keep the gateway safe", "The real tunnel, device authentication and traffic forwarding are still being built.")
            } else {
                Text("Join a family network", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                StepCard("Invitation linking comes next", "The dashboard currently creates invitation links and QR codes. Native app linking will be connected in a later step.")
                StepCard("Internet is required first", "A remote phone needs an existing internet connection before it can reach the home gateway.")
            }

            Button(
                onClick = onRequestVpnPermission,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(if (permissionGranted) "Check VPN permission" else "Request Android VPN permission")
            }

            Text(
                text = permissionMessage,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Safety status: NOT CONNECTED · No traffic is being routed.",
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.error
            )
            Text(
                text = "ONEWIFI Private · Android foundation 0.1.0",
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun StepCard(title: String, detail: String) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(title, fontWeight = FontWeight.SemiBold)
            Text(detail, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

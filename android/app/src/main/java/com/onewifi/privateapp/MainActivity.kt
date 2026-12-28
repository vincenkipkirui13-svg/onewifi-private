package com.onewifi.privateapp

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private enum class AppMode { HOME, REMOTE }

private const val ONEWIFI_SERVICE_URL = "https://product-import-website.vercel.app"

class MainActivity : ComponentActivity() {
    private var permissionGranted by mutableStateOf(false)
    private var permissionMessage by mutableStateOf(
        "VPN permission has not been requested on this phone."
    )
    private var invitationCode by mutableStateOf("")
    private var joinMessage by mutableStateOf("")
    private var joining by mutableStateOf(false)
    private var heartbeatJob: Job? = null
    private var gatewayStatusJob: Job? = null
    private var isHomeGateway by mutableStateOf(false)
    private var gatewayLeaseBusy by mutableStateOf(false)
    private var gatewayLeaseMessage by mutableStateOf("Check the active family Home Gateway.")
    private var activeGatewayName by mutableStateOf<String?>(null)
    private var isApprovedRemoteDevice by mutableStateOf(false)
    private var remoteProvisioningBusy by mutableStateOf(false)
    private var remoteProvisioningMessage by mutableStateOf("Remote peer has not been requested yet.")
    private var gatewayPendingCount by mutableStateOf(0)
    private var gatewaySyncMessage by mutableStateOf("Gateway peer queue has not been checked yet.")
    private var gatewaySyncing by mutableStateOf(false)
    private var gatewayEngineBusy by mutableStateOf(false)
    private var gatewayEngineMessage by mutableStateOf("Experimental UDP listener has not been started.")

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

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (!granted) {
                gatewayLeaseMessage =
                    "Notification permission was denied. Android may hide the gateway service notification, but the service can still run."
            }
            activateGatewayAfterNotificationPermission()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        permissionGranted = VpnService.prepare(this) == null
        if (permissionGranted) {
            permissionMessage = "VPN permission is already granted. No tunnel is running yet."
        }
        acceptInvitationIntent(intent)
        setContent {
            MaterialTheme {
                OnewifiScreen(
                    permissionGranted = permissionGranted,
                    permissionMessage = permissionMessage,
                    invitationCode = invitationCode,
                    joinMessage = joinMessage,
                    joining = joining,
                    onRequestVpnPermission = ::requestVpnPermission,
                    onJoinNetwork = ::joinNetwork,
                    isHomeGateway = isHomeGateway,
                    gatewayLeaseBusy = gatewayLeaseBusy,
                    gatewayLeaseMessage = gatewayLeaseMessage,
                    activeGatewayName = activeGatewayName,
                    onActivateGateway = ::activateThisPhoneAsGateway,
                    onReleaseGateway = ::releaseThisPhoneAsGateway,
                    gatewayPendingCount = gatewayPendingCount,
                    gatewaySyncMessage = gatewaySyncMessage,
                    gatewaySyncing = gatewaySyncing,
                    onSyncGatewayPeers = ::syncGatewayPeers,
                    gatewayEngineBusy = gatewayEngineBusy,
                    gatewayEngineMessage = gatewayEngineMessage,
                    onStartGatewayEngine = ::startGatewayEngine,
                    isApprovedRemoteDevice = isApprovedRemoteDevice,
                    remoteProvisioningBusy = remoteProvisioningBusy,
                    remoteProvisioningMessage = remoteProvisioningMessage,
                    onRequestRemoteProvisioning = ::requestRemoteProvisioning
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        gatewayStatusJob?.cancel()
        gatewayStatusJob = lifecycleScope.launch {
            while (isActive) {
                gatewayEngineMessage = GatewayForegroundService.statusMessage()
                delay(750)
            }
        }
        heartbeatJob?.cancel()
        heartbeatJob = lifecycleScope.launch {
            while (isActive) {
                try {
                    val credential = withContext(Dispatchers.IO) {
                        DeviceKeyStore(this@MainActivity).getDeviceCredential()
                    }
                    if (!credential.isNullOrBlank()) {
                        val heartbeat = DeviceHeartbeatApi().sendHeartbeat(ONEWIFI_SERVICE_URL, credential)
                        val wasHomeGateway = isHomeGateway
                        isHomeGateway = heartbeat.approved && heartbeat.isHomeGateway
                        if (wasHomeGateway && !isHomeGateway) {
                            GatewayForegroundService.stop(this@MainActivity)
                        } else if (isHomeGateway) {
                            // Reconcile the foreground lease/Wi-Fi monitor whenever the owner
                            // reopens the app. The service is idempotent while already active.
                            GatewayForegroundService.startMonitoring(this@MainActivity)
                        }
                        isApprovedRemoteDevice = heartbeat.approved && !heartbeat.isHomeGateway
                        if (isHomeGateway) {
                            refreshGatewayPeerQueue(credential)
                        } else {
                            gatewayPendingCount = 0
                            gatewaySyncMessage = if (heartbeat.approved) {
                                "This device is not the selected home gateway."
                            } else {
                                "Waiting for owner approval before gateway sync."
                            }
                        }
                        refreshGatewayLeaseStatus(credential)
                    }
                } catch (_: Exception) {
                    // A missed heartbeat is safe: the server will age this device offline.
                }
                delay(30_000)
            }
        }
    }

    override fun onStop() {
        heartbeatJob?.cancel()
        heartbeatJob = null
        gatewayStatusJob?.cancel()
        gatewayStatusJob = null
        super.onStop()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        acceptInvitationIntent(intent)
    }

    private fun acceptInvitationIntent(intent: Intent?) {
        val uri = intent?.data ?: return
        val directCode = uri.getQueryParameter("code")
        val fragment = uri.fragment.orEmpty()
        val fragmentQuery = fragment.substringAfter('?', "")
        val fragmentCode = if (fragmentQuery.isNotBlank()) {
            Uri.parse("https://onewifi.invalid/?$fragmentQuery").getQueryParameter("code")
        } else null
        val code = directCode ?: fragmentCode
        if (!code.isNullOrBlank()) {
            invitationCode = code.take(128)
            joinMessage = "Invitation link received. Enter the password shared separately by the network owner."
        } else {
            joinMessage = "This link does not contain a valid ONEWIFI invitation code."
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

    private suspend fun refreshGatewayLeaseStatus(credential: String) {
        try {
            val status = GatewayLeaseApi().getStatus(ONEWIFI_SERVICE_URL, credential)
            activeGatewayName = status.deviceName
            gatewayLeaseMessage = status.message
            val wasGateway = isHomeGateway
            isHomeGateway = status.thisDeviceActive
            if (wasGateway && !isHomeGateway) GatewayForegroundService.stop(this)
        } catch (error: Exception) {
            gatewayLeaseMessage = error.message ?: "Could not check the active Home Gateway."
        }
    }

    private fun activateThisPhoneAsGateway() {
        if (gatewayLeaseBusy) return
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        activateGatewayAfterNotificationPermission()
    }

    private fun activateGatewayAfterNotificationPermission() {
        if (gatewayLeaseBusy) return
        gatewayLeaseBusy = true
        gatewayLeaseMessage = "Requesting the temporary Home Gateway role…"
        lifecycleScope.launch {
            try {
                val credential = withContext(Dispatchers.IO) { DeviceKeyStore(this@MainActivity).getDeviceCredential() }
                if (credential.isNullOrBlank()) {
                    gatewayLeaseMessage = "This phone has no enrolled device credential. Join the family network first."
                } else {
                    val result = GatewayLeaseApi().activate(ONEWIFI_SERVICE_URL, credential)
                    isHomeGateway = true
                    activeGatewayName = result.deviceName
                    GatewayForegroundService.startMonitoring(this@MainActivity)
                    gatewayLeaseMessage = result.message + " The foreground service monitors the gateway lease and home Wi-Fi. Internet forwarding is not ready yet."
                }
            } catch (error: Exception) {
                gatewayLeaseMessage = error.message ?: "Could not activate this phone as Home Gateway."
            } finally {
                gatewayLeaseBusy = false
            }
        }
    }

    private fun releaseThisPhoneAsGateway() {
        if (gatewayLeaseBusy) return
        gatewayLeaseBusy = true
        gatewayLeaseMessage = "Releasing this phone's Home Gateway role…"
        lifecycleScope.launch {
            try {
                val credential = withContext(Dispatchers.IO) { DeviceKeyStore(this@MainActivity).getDeviceCredential() }
                if (credential.isNullOrBlank()) {
                    gatewayLeaseMessage = "This phone has no enrolled device credential."
                } else {
                    val result = GatewayLeaseApi().release(ONEWIFI_SERVICE_URL, credential)
                    GatewayForegroundService.stop(this@MainActivity)
                    isHomeGateway = false
                    gatewayPendingCount = 0
                    activeGatewayName = null
                    gatewayLeaseMessage = result.message
                }
            } catch (error: Exception) {
                gatewayLeaseMessage = error.message ?: "Could not release the Home Gateway role."
            } finally {
                gatewayLeaseBusy = false
            }
        }
    }

    private suspend fun refreshGatewayPeerQueue(credential: String) {
        try {
            val queue = GatewayPeerSyncApi().fetchPendingPeers(ONEWIFI_SERVICE_URL, credential)
            gatewayPendingCount = queue.peers.size
            gatewaySyncMessage = if (queue.peers.isEmpty()) {
                "No valid pending peer requests. The UDP listener needs at least one approved peer request."
            } else {
                "${queue.peers.size} valid peer request(s) waiting for gateway installation. The experimental listener supports up to sixteen peers per run."
            }
            if (queue.rejectedCount > 0) {
                gatewaySyncMessage += " Rejected ${queue.rejectedCount} malformed peer record(s)."
            }
        } catch (error: Exception) {
            gatewaySyncMessage = error.message ?: "Could not sync the gateway peer queue."
        }
    }

    private fun syncGatewayPeers() {
        if (gatewaySyncing || !isHomeGateway) return
        gatewaySyncing = true
        lifecycleScope.launch {
            try {
                val credential = withContext(Dispatchers.IO) {
                    DeviceKeyStore(this@MainActivity).getDeviceCredential()
                }
                if (credential.isNullOrBlank()) {
                    gatewaySyncMessage = "This device has no stored gateway credential. Re-enrol it."
                } else {
                    refreshGatewayPeerQueue(credential)
                }
            } finally {
                gatewaySyncing = false
            }
        }
    }

    private fun startGatewayEngine() {
        if (gatewayEngineBusy || !isHomeGateway) return
        gatewayEngineBusy = true
        gatewayEngineMessage = "Checking approved peer requests and requesting a short-lived UDP challenge…"
        lifecycleScope.launch {
            try {
                val credential = withContext(Dispatchers.IO) {
                    DeviceKeyStore(this@MainActivity).getDeviceCredential()
                }
                if (credential.isNullOrBlank()) {
                    gatewayEngineMessage = "This phone has no stored gateway credential. Re-enrol it."
                    return@launch
                }
                val queue = GatewayPeerSyncApi().fetchPendingPeers(ONEWIFI_SERVICE_URL, credential)
                gatewayPendingCount = queue.peers.size
                if (queue.peers.isEmpty()) {
                    gatewayEngineMessage = "There are no valid peer requests waiting for installation."
                    return@launch
                }
                if (queue.peers.size > GatewayConfigBuilder.MAX_GATEWAY_PEERS) {
                    gatewayEngineMessage = "There are ${queue.peers.size} assigned peers. This gateway supports at most ${GatewayConfigBuilder.MAX_GATEWAY_PEERS}; no peers were started."
                    return@launch
                }
                val challenge = UdpChallengeApi().requestChallenge(ONEWIFI_SERVICE_URL, credential)
                val config = withContext(Dispatchers.IO) {
                    val privateKey = DeviceKeyStore(this@MainActivity).getOrCreatePrivateKeyForGateway()
                    GatewayConfigBuilder.build(
                        gatewayPrivateKey = privateKey,
                        peers = queue.peers,
                        udpChallenge = challenge
                    )
                }
                GatewayForegroundService.start(this@MainActivity, config)
                gatewayEngineMessage = "Starting experimental UDP listener for ${queue.peers.size} peer(s)… Socket readiness will be reported below. Endpoint verification and internet forwarding are not confirmed."
            } catch (error: Exception) {
                gatewayEngineMessage = error.message ?: "Could not prepare the experimental UDP listener."
            } finally {
                gatewayEngineBusy = false
            }
        }
    }

    private fun requestRemoteProvisioning() {
        if (remoteProvisioningBusy || !isApprovedRemoteDevice) return
        remoteProvisioningBusy = true
        remoteProvisioningMessage = "Requesting a peer assignment securely…"
        lifecycleScope.launch {
            try {
                val credential = withContext(Dispatchers.IO) {
                    DeviceKeyStore(this@MainActivity).getDeviceCredential()
                }
                if (credential.isNullOrBlank()) {
                    remoteProvisioningMessage = "This phone has no stored device credential. Rejoin the family network."
                } else {
                    val api = RemotePeerProvisioningApi()
                    val request = api.requestAssignment(ONEWIFI_SERVICE_URL, credential)
                    val result = if (request.provisioned) {
                        api.fetchConfiguration(ONEWIFI_SERVICE_URL, credential)
                    } else {
                        request
                    }
                    remoteProvisioningMessage = result.message +
                        if (result.configuration != null) {
                            " Public peer details were validated locally. The VPN remains inactive until the home gateway data path is verified."
                        } else {
                            " No VPN configuration has been activated."
                        }
                }
            } catch (error: Exception) {
                remoteProvisioningMessage = error.message ?: "Could not request remote peer provisioning."
            } finally {
                remoteProvisioningBusy = false
            }
        }
    }

    private fun joinNetwork(code: String, password: String, deviceName: String) {
        if (joining) return
        joining = true
        joinMessage = "Verifying invitation securely…"
        lifecycleScope.launch {
            try {
                val token = InvitationApi().verifyInvitation(
                    ONEWIFI_SERVICE_URL,
                    code,
                    password
                )
                val publicKey = withContext(Dispatchers.IO) {
                    DeviceKeyStore(this@MainActivity).getOrCreatePublicKey()
                }
                val result = EnrollmentApi().registerDevice(
                    ONEWIFI_SERVICE_URL,
                    token,
                    deviceName,
                    publicKey
                )
                withContext(Dispatchers.IO) {
                    DeviceKeyStore(this@MainActivity).saveDeviceCredential(result.deviceCredential)
                }
                val heartbeat = DeviceHeartbeatApi().sendHeartbeat(
                    ONEWIFI_SERVICE_URL,
                    result.deviceCredential
                )
                isHomeGateway = heartbeat.approved && heartbeat.isHomeGateway
                isApprovedRemoteDevice = heartbeat.approved && !heartbeat.isHomeGateway
                joinMessage = if (heartbeat.approved) {
                    "Device registered and authenticated. Connection status: ${heartbeat.connectionStatus}. Your private key stayed on this phone. The VPN is not active yet."
                } else {
                    "Device registered as ${result.status}. Waiting for owner approval. Your private key stayed on this phone. The VPN is not active yet."
                }
                invitationCode = ""
            } catch (error: Exception) {
                joinMessage = error.message ?: "Could not join the family network. Please try again."
            } finally {
                joining = false
            }
        }
    }
}

@Composable
private fun OnewifiScreen(
    permissionGranted: Boolean,
    permissionMessage: String,
    invitationCode: String,
    joinMessage: String,
    joining: Boolean,
    onRequestVpnPermission: () -> Unit,
    onJoinNetwork: (String, String, String) -> Unit,
    isHomeGateway: Boolean,
    gatewayLeaseBusy: Boolean,
    gatewayLeaseMessage: String,
    activeGatewayName: String?,
    onActivateGateway: () -> Unit,
    onReleaseGateway: () -> Unit,
    gatewayPendingCount: Int,
    gatewaySyncMessage: String,
    gatewaySyncing: Boolean,
    onSyncGatewayPeers: () -> Unit,
    gatewayEngineBusy: Boolean,
    gatewayEngineMessage: String,
    onStartGatewayEngine: () -> Unit,
    isApprovedRemoteDevice: Boolean,
    remoteProvisioningBusy: Boolean,
    remoteProvisioningMessage: String,
    onRequestRemoteProvisioning: () -> Unit
) {
    var mode by remember { mutableStateOf(if (invitationCode.isNotBlank()) AppMode.REMOTE else AppMode.HOME) }
    LaunchedEffect(invitationCode) {
        if (invitationCode.isNotBlank()) mode = AppMode.REMOTE
    }
    var code by remember(invitationCode) { mutableStateOf(invitationCode) }
    var password by remember { mutableStateOf("") }
    var deviceName by remember { mutableStateOf("My Android phone") }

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
            Text(text = "Private", fontSize = 30.sp, fontWeight = FontWeight.Bold)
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
                        text = "This build can securely register an invited device. It does not yet share this phone's internet or connect a remote tunnel."
                    )
                }
            }

            if (mode == AppMode.HOME) {
                Text("Home gateway setup", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                Card(modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(16.dp)) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Temporary family Home Gateway", fontWeight = FontWeight.SemiBold)
                        Text(activeGatewayName?.let { "Current gateway: $it" } ?: "No active gateway is currently reported.")
                        Text(gatewayLeaseMessage, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Button(
                            onClick = onActivateGateway,
                            modifier = Modifier.fillMaxWidth(),
                            enabled = !gatewayLeaseBusy && !isHomeGateway
                        ) { Text(if (gatewayLeaseBusy) "Updating gateway…" else "Activate this phone as Home Gateway") }
                        OutlinedButton(
                            onClick = onReleaseGateway,
                            modifier = Modifier.fillMaxWidth(),
                            enabled = !gatewayLeaseBusy && isHomeGateway
                        ) { Text("Release Home Gateway role") }
                        Text(
                            "Only one approved phone can hold the role at a time. Its foreground service can monitor the 90-second lease and validated home Wi-Fi even when no peers are waiting. The experimental listener is separate, and internet forwarding is not ready.",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                StepCard("1. Stay on home WiFi", "Keep this Android phone connected to your home router and power.")
                StepCard("2. Allow VPN permission", "Android requires your approval before an app can create a VPN connection.")
                StepCard("3. Keep the gateway safe", "The home-side tunnel server and traffic forwarding are still being built.")
                if (isHomeGateway) {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text("Gateway peer requests", fontWeight = FontWeight.SemiBold)
                            Text("Pending requests: $gatewayPendingCount")
                            Text(gatewaySyncMessage, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Button(
                                onClick = onSyncGatewayPeers,
                                modifier = Modifier.fillMaxWidth(),
                                enabled = !gatewaySyncing
                            ) {
                                Text(if (gatewaySyncing) "Checking requests…" else "Sync peer requests")
                            }
                            Button(
                                onClick = onStartGatewayEngine,
                                modifier = Modifier.fillMaxWidth(),
                                enabled = !gatewayEngineBusy && gatewayPendingCount in 1..3
                            ) {
                                Text(if (gatewayEngineBusy) "Preparing UDP listener…" else "Prepare & start experimental UDP listener")
                            }
                            Text(gatewayEngineMessage, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(
                                "This requests a short-lived UDP challenge and starts the native listener with up to three queued peers. It does not acknowledge peer installation or forward internet traffic.",
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else {
                if (isApprovedRemoteDevice) {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text("Remote connection provisioning", fontWeight = FontWeight.SemiBold)
                            Text(
                                "Request an approved peer assignment and check whether the home gateway has installed it and published a verified endpoint.",
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Button(
                                onClick = onRequestRemoteProvisioning,
                                modifier = Modifier.fillMaxWidth(),
                                enabled = !remoteProvisioningBusy
                            ) {
                                Text(if (remoteProvisioningBusy) "Checking gateway…" else "Request / check connection")
                            }
                            Text(
                                remoteProvisioningMessage,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Text(
                                "The app never activates the VPN from an unverified endpoint. Your private key remains on this phone.",
                                fontSize = 12.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
                Text("Join a family network", fontSize = 20.sp, fontWeight = FontWeight.Bold)
                StepCard("1. Open your invitation", "Tap the secure invitation link or scan its QR code. The invitation code will appear below.")
                StepCard("2. Enter the separate password", "Ask the network owner for the password. It is never included in the link or QR code.")
                OutlinedTextField(
                    value = code,
                    onValueChange = { code = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Invitation code") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Invitation password") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
                OutlinedTextField(
                    value = deviceName,
                    onValueChange = { deviceName = it.take(64) },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Name this device") },
                    singleLine = true
                )
                Button(
                    onClick = { onJoinNetwork(code.trim(), password, deviceName.trim()) },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !joining && code.isNotBlank() && password.isNotBlank() && deviceName.isNotBlank()
                ) {
                    Text(if (joining) "Verifying and registering…" else "Verify invitation & register device")
                }
                if (joinMessage.isNotBlank()) {
                    Text(joinMessage, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Text(
                    text = "Registration creates this phone's WireGuard identity locally and sends only its public key. This does not activate the VPN.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 13.sp
                )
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
                text = "ONEWIFI Private · Android foundation 0.2.0",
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

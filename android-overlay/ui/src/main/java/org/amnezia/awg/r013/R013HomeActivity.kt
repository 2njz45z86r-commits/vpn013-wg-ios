// SPDX-License-Identifier: MIT
package org.amnezia.awg.r013

import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.appbar.MaterialToolbar
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.snackbar.Snackbar
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.amnezia.awg.Application
import org.amnezia.awg.R
import org.amnezia.awg.activity.MainActivity
import org.amnezia.awg.activity.SettingsActivity
import org.amnezia.awg.activity.TunnelCreatorActivity
import org.amnezia.awg.backend.GoBackend
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.model.ObservableTunnel
import org.amnezia.awg.util.TunnelImporter
import java.text.DateFormat
import java.util.Date

/** Native Material surface for the owner-approved R013 list and current server. */
class R013HomeActivity : AppCompatActivity() {
    private companion object { const val HOLD_MILLIS = 2000L }
    private val registry by lazy { ProfileRegistry.get(this) }
    private lateinit var root: FrameLayout
    private lateinit var content: LinearLayout
    private lateinit var rows: LinearLayout
    private lateinit var summaryTitle: TextView
    private lateinit var summaryDetails: TextView
    private lateinit var routingDetails: TextView
    private lateinit var currentPing: MaterialButton
    private lateinit var currentPower: MaterialButton
    private lateinit var connectionCard: MaterialCardView
    private lateinit var allPing: MaterialButton
    private lateinit var countLabel: TextView
    private lateinit var automaticToggle: MaterialButton
    private var applyingAutomatic = false
    private var automaticReady = false
    private var selectedSection = "AMNEZIAWG"
    private var incomingSection = false
    private var importDialog: androidx.appcompat.app.AlertDialog? = null
    private val proxyStore by lazy { ProxyRegistry(registry.vault) }
    private var pendingProxy: String? = null
    private val proxyPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val id = pendingProxy; pendingProxy = null
        if (id != null && result.resultCode == RESULT_OK) connectProxy(id)
    }
    private var listSignature = ""
    private var currentIdentity = ""
    private val trafficSampler = TrafficDisplay.Sampler()
    private var currentHost: String? = null
    private var currentMeasurement: Pair<String, Long?>? = null
    private var pingJob: Job? = null
    private var batchJob: Job? = null
    private var connecting = false
    private var pendingError: String? = null
    private var pendingTunnel: ObservableTunnel? = null
    private val pings = HashMap<String, Pair<String, Long?>>()
    private val selectedProxy = HashMap<String, String>()
    private val fileResult = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> if (uri != null) importFile(uri) }
    private val trialNotificationsPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        NativeTrial.show(this) { listSignature = "" }
    }
    private val permissionResult = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val pending = pendingTunnel; pendingTunnel = null
        if (pending != null && result.resultCode == RESULT_OK) connect(pending, true)
        else feedback("Подключение отменено")
    }
    private val qrResult = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let { text ->
            if (handlePanelSystemLink(text.trim())) return@let
            if (selectedSection != "AMNEZIAWG") {
                val section = ProxyProfile.Section.valueOf(selectedSection)
                launchOffline { "Добавлено профилей: ${proxyStore.importText(section, text).size}" }
                return@let
            }
            lifecycleScope.launch {
                try { val config = withContext(Dispatchers.IO) { ProfileRegistry.parse(text) }
                    askName("Новый профиль", "Профиль") { name -> launchOffline { registry.create(name, config); "Профиль добавлен" } }
                } catch (_: Exception) { feedback("QR не содержит подходящую конфигурацию AmneziaWG") }
            }
        }
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        root = FrameLayout(this).apply { setBackgroundColor(color(R.color.r013_background)) }
        val scroll = ScrollView(this).apply { isFillViewport = true }
        content = vertical().apply { setPadding(dp(20), dp(8), dp(20), dp(20)) }
        scroll.addView(content, FrameLayout.LayoutParams(-1, -2))
        val width = if (resources.configuration.screenWidthDp >= 720) dp(720) else -1
        root.addView(scroll, FrameLayout.LayoutParams(width, -1, Gravity.TOP or Gravity.CENTER_HORIZONTAL))
        setContentView(root)
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            val ime = insets.getInsets(WindowInsetsCompat.Type.ime())
            view.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, ime.bottom)); insets
        }
        WindowCompat.getInsetsController(window, root).isAppearanceLightStatusBars = false
        WindowCompat.getInsetsController(window, root).isAppearanceLightNavigationBars = false
        val toolbar = MaterialToolbar(this).apply {
            title = "VPN013"; setTitleTextColor(color(R.color.r013_text)); setNavigationIcon(R.drawable.ic_r013_settings)
            navigationContentDescription = "Настройки и обновления"; setNavigationIconTint(color(R.color.r013_accent))
            setNavigationOnClickListener { settings() }
            val addID = View.generateViewId()
            val statusID = View.generateViewId()
            menu.add(0, addID, 0, "Добавить").apply { setIcon(R.drawable.ic_r013_add); setShowAsAction(2) }
            menu.add(0, statusID, 1, "Управление подключением").apply { setIcon(android.R.drawable.ic_menu_info_details); setShowAsAction(2) }
            setOnMenuItemClickListener { item ->
                when (item.itemId) {
                    addID -> { addMenu(); true }
                    statusID -> { showConnectionPopup(); true }
                    else -> false
                }
            }
        }
        content.addView(toolbar, LinearLayout.LayoutParams(-1, dp(64)))
        val tabs = horizontal()
        listOf("HAPP", "AMNEZIAWG", "BLACKTEMPLE").forEach { section ->
            tabs.addView(button(UnifiedAutoCoordinator.label(section)) {
                selectedSection = section; listSignature = ""
                lifecycleScope.launch {
                    withContext(Dispatchers.IO) { registry.vault.edit { it.put("selectedSection", section) } }
                    renderRows(true)
                }
            }.apply { textSize = 11f; minWidth = 0; setPadding(dp(2), 0, dp(2), 0) }, LinearLayout.LayoutParams(0, dp(48), 1f))
        }
        content.addView(tabs)
        lifecycleScope.launch {
            val rememberedSection = withContext(Dispatchers.IO) {
                val active = ProxyVpnService.activeId
                ProxyProfile.Section.values().firstOrNull { kind -> proxyStore.list(kind).any { it.id == active } }?.name
                    ?: registry.vault.read().optString("selectedSection", "AMNEZIAWG").takeIf {
                        it in listOf("AMNEZIAWG", "HAPP", "INCY", "BLACKTEMPLE")
                    } ?: "AMNEZIAWG"
            }
            if (!incomingSection) selectedSection = catalogSection(rememberedSection)
            listSignature = ""
        }
        automaticToggle = MaterialButton(this, null, com.google.android.material.R.attr.borderlessButtonStyle).apply {
            text = "Авто"; textSize = 10f; isAllCaps = false; isCheckable = true
            contentDescription = "Режим Авто"; isEnabled = false
            minWidth = 0; minimumWidth = 0; minHeight = 0; minimumHeight = 0
            insetTop = 0; insetBottom = 0; setPadding(0,0,0,0); cornerRadius = dp(18); strokeWidth = dp(1)
            strokeColor = ColorStateList.valueOf(color(R.color.r013_accent))
            val states = arrayOf(intArrayOf(android.R.attr.state_checked), intArrayOf())
            backgroundTintList = ColorStateList(states,intArrayOf(color(R.color.r013_accent),color(R.color.r013_background)))
            setTextColor(ColorStateList(states,intArrayOf(color(R.color.r013_background),color(R.color.r013_secondary))))
            setOnClickListener { if (automaticReady && !applyingAutomatic) applyAutomatic(isChecked) }
        }
        val automaticHit = FrameLayout(this).apply { addView(automaticToggle,FrameLayout.LayoutParams(dp(36),dp(36),Gravity.CENTER)) }
        automaticHit.post {
            val bounds = android.graphics.Rect(); automaticToggle.getHitRect(bounds); bounds.inset(-dp(6),-dp(6))
            automaticHit.touchDelegate = android.view.TouchDelegate(bounds,automaticToggle)
        }
        toolbar.titleMarginStart = dp(48)
        toolbar.addView(automaticHit, androidx.appcompat.widget.Toolbar.LayoutParams(dp(48),dp(48),Gravity.START).apply { marginStart=dp(48) })
        lifecycleScope.launch {
            try { setAutomaticChecked(withContext(Dispatchers.IO) { registry.automaticEnabled() }); automaticReady = true; automaticToggle.isEnabled = true }
            catch (_: Exception) { feedback("Не удалось прочитать настройку Авто. Откройте настройки и повторите.") }
        }
        connectionCard = MaterialCardView(this).apply {
            radius = dp(14).toFloat(); cardElevation = 0f; strokeWidth = dp(1); strokeColor = color(R.color.r013_separator)
            setCardBackgroundColor(color(R.color.r013_background))
        }
        val inside = horizontal().apply { setPadding(dp(16), dp(12), dp(12), dp(16)) }
        val labels = vertical()
        summaryTitle = text("VPN отключён", 22, true)
        labels.addView(summaryTitle)
        summaryDetails = text("Выберите профиль ниже", 14).apply { tag = "vpn013.current.traffic"; setTextColor(color(R.color.r013_secondary)); setPadding(0, dp(4), 0, 0) }
        labels.addView(summaryDetails)
        routingDetails = text("Российские IP-сети — напрямую; остальные — через VPN", 12).apply {
            setTextColor(color(R.color.r013_secondary)); setPadding(0, dp(6), 0, 0)
        }
        labels.addView(routingDetails)
        inside.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
        val controls = vertical().apply { gravity = Gravity.CENTER_HORIZONTAL }
        currentPower = iconButton(R.drawable.ic_r013_power, "Подключить VPN") { }.apply {
            tag = "vpn013.current.power"; iconSize = dp(42); isEnabled = false
        }
        controls.addView(currentPower, LinearLayout.LayoutParams(dp(76), dp(76)))
        currentPing = iconButton(R.drawable.ic_r013_ping, "Проверить пинг текущего сервера") { pingCurrent() }.apply {
            tag = "vpn013.current.ping"; isEnabled = false
        }
        controls.addView(currentPing, LinearLayout.LayoutParams(dp(48), dp(48)).apply { topMargin = dp(8) })
        inside.addView(controls, LinearLayout.LayoutParams(dp(80), -2).apply { marginStart = dp(8) })
        connectionCard.addView(inside)
        val heading = horizontal().apply { setPadding(0, dp(20), 0, dp(8)) }
        countLabel = text("Профили", 18, true)
        heading.addView(countLabel, LinearLayout.LayoutParams(0, -2, 1f))
        allPing = button("Проверить пинг") { pingAll() }
        heading.addView(allPing, LinearLayout.LayoutParams(-2, -2))
        content.addView(heading)
        content.addView(button("Удалить выбранные профили…") { chooseProfilesToDelete() })
        content.addView(text("Пинг адреса сервера · по текущему маршруту", 12).apply { setTextColor(color(R.color.r013_secondary)); setPadding(0, 0, 0, dp(12)) })
        rows = vertical(); content.addView(rows)
        val footer = button("Разработчик · @R013_Support") { open("https://t.me/R013_Support") }.apply {
            textSize = 12f; icon = getDrawable(R.drawable.ic_r013_telegram); iconSize = dp(14); setTextColor(color(R.color.r013_secondary))
        }
        content.addView(footer, LinearLayout.LayoutParams(-2, -2).apply { gravity = Gravity.CENTER_HORIZONTAL; topMargin = dp(24) })
        lifecycleScope.launch { repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                try { renderCurrent(); renderRows() }
                catch (_: Exception) { summaryDetails.text = "Не удалось прочитать защищённые данные. Откройте настройки и повторите." }
                try { if (ClientUpdates.applyPending()) renderRows() }
                catch (e: Exception) { if (pendingError != e.message) { pendingError = e.message; feedback(e.message ?: "Обновление конфигураций отложено") } }
                delay(2000)
            }
        } }
        handleSharedFile(intent)
        lifecycleScope.launch { ClientUpdates.checkDaily(this@R013HomeActivity) { message -> feedback(message) } }
    }
    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); setIntent(intent); handleSharedFile(intent); TrialExpiryNotifications.handleOpen(this,intent) }
    private fun showConnectionPopup() {
        (connectionCard.parent as? ViewGroup)?.removeView(connectionCard)
        val scroll = ScrollView(this).apply {
            setPadding(dp(16), dp(8), dp(16), dp(8))
            addView(connectionCard, FrameLayout.LayoutParams(-1, -2))
        }
        val popup = MaterialAlertDialogBuilder(this)
            .setTitle(UnifiedAutoCoordinator.label(selectedSection))
            .setView(scroll)
            .setNegativeButton("Закрыть", null)
            .create()
        popup.setOnDismissListener { (connectionCard.parent as? ViewGroup)?.removeView(connectionCard) }
        popup.show()
        lifecycleScope.launch { renderCurrent() }
    }
    override fun onResume() {
        super.onResume()
        ClientUpdates.resumePendingInstall(this)
        TrialExpiryNotifications.scheduleAll(this)
        TrialExpiryNotifications.handleOpen(this,intent)
        NativeTrial.resumeRenewal(this) { listSignature = "" }
    }
    private fun handleSharedFile(intent: Intent) {
        if (intent.action==Intent.ACTION_VIEW && intent.data?.scheme.equals("vpn013",true)) {
            try {
                val (section,text)=ProxySubscription.handoff(intent.data.toString())
                incomingSection=true;selectedSection=catalogSection(section);listSignature="";intent.action=null
                if(section=="AMNEZIAWG") fileResult.launch(arrayOf("application/zip","application/x-zip-compressed","text/plain","application/octet-stream"))
                else if(importDialog?.isShowing != true) showProxyInput(ProxyProfile.Section.valueOf(section),text ?: "")
                else feedback("Сначала завершите ввод текущего ключа. Введённый текст сохранён.")
            } catch (_:Exception) { feedback("Ссылка VPN013 не содержит поддерживаемую конфигурацию.") }
            return
        }
        @Suppress("DEPRECATION") val uri = if (intent.action == Intent.ACTION_SEND) intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM) else if (intent.action == Intent.ACTION_VIEW) intent.data else null
        if (uri != null && uri.scheme in listOf("content", "file")) { intent.action = null; importFile(uri) }
    }
    private fun importFile(uri: Uri) {
        lifecycleScope.launch {
            try {
                val identified = withContext(Dispatchers.IO) {
                    contentResolver.openInputStream(uri)!!.use { input ->
                        val bytes = ArchiveReader.bounded(input, 8_388_608)
                        if (bytes.size >= 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4b.toByte()) ArchiveReader.ownerSection(bytes) else null
                    }
                }
                if (identified != null) { incomingSection = true; selectedSection = catalogSection(identified); listSignature = ""; renderRows() }
                importFileInSection(uri, identified ?: selectedSection)
            } catch (_: Exception) { feedback("Не удалось открыть файл. Прежние профили сохранены.") }
        }
    }
    private fun importFileInSection(uri: Uri, sourceSection: String) {
        if (sourceSection != "AMNEZIAWG") {
            val section = ProxyProfile.Section.valueOf(sourceSection)
            lifecycleScope.launch {
                try {
                    val text = withContext(Dispatchers.IO) { contentResolver.openInputStream(uri)!!.use { input ->
                        val bytes = ArchiveReader.bounded(input, 8_388_608)
                        if (bytes.size >= 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4b.toByte()) return@use ArchiveReader.subscription(bytes)
                        Charsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                            .decode(java.nio.ByteBuffer.wrap(bytes)).toString()
                    } }
                    val normalized = ProxySubscription.normalizeInput(text)
                    if (handlePanelSystemLink(normalized)) return@launch
                    if (normalized.startsWith("https://", true)) {
                        val count = OfflineChanges.apply {
                            val source = proxyStore.source(section, normalized)
                            proxyStore.reconcile(source, ProxySubscription.fetch(source))
                        }
                        listSignature = ""; renderRows(); feedback("Добавлено профилей: $count"); return@launch
                    }
                    OfflineChanges.apply { proxyStore.importText(section, text) }; listSignature = ""; renderRows()
                } catch (_: Exception) { feedback("Файл не содержит поддерживаемую конфигурацию. Прежние профили сохранены.") }
            }; return
        }
        lifecycleScope.launch { TunnelImporter.importTunnel(contentResolver, uri) { feedback(it.toString()); listSignature = "" } }
    }
    private fun addMenu() {
        if (selectedSection != "AMNEZIAWG") { proxyAddMenu(); return }
        val dialog = BottomSheetDialog(this)
        val box = vertical().apply { setPadding(dp(20), dp(12), dp(20), dp(24)) }
        box.addView(text("Добавить профиль", 22, true).apply { setPadding(dp(12), dp(12), dp(12), dp(16)) })
        val items = listOf<Pair<String, () -> Unit>>(
            "Купить конфигурацию" to { open(ClientProtocol.BOT) },
            NativeTrial.LABEL to {
                val notificationState=getSharedPreferences("trial-notification-permission",MODE_PRIVATE)
                if (android.os.Build.VERSION.SDK_INT >= 33 && !notificationState.getBoolean("asked",false) && androidx.core.content.ContextCompat.checkSelfPermission(this, android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                    notificationState.edit().putBoolean("asked",true).apply()
                    trialNotificationsPermission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
                } else NativeTrial.show(this) { listSignature = "" }
            },
            "Продлить конфигурацию" to { NativeTrial.renewalMenu(this) },
            "Создать режим Авто" to { createAuto() },
            "Импорт из файла или ZIP" to { fileResult.launch(arrayOf("*/*")) },
            "Сканировать QR-код" to { qrResult.launch(ScanOptions().setOrientationLocked(false).setBeepEnabled(false).setPrompt("Конфигурация AmneziaWG")) },
            "Вставить ссылку панели" to { showProxyInput(ProxyProfile.Section.HAPP) },
            "Создать с нуля" to { startActivity(Intent(this, TunnelCreatorActivity::class.java)) }
        )
        items.forEach { (label, action) -> box.addView(button(label) { dialog.dismiss(); action() }.apply { gravity = Gravity.START or Gravity.CENTER_VERTICAL; minimumHeight = dp(52) }) }
        dialog.setContentView(ScrollView(this).apply { addView(box) }); dialog.show()
    }
    private fun settings() {
        MaterialAlertDialogBuilder(this).setTitle("VPN013").setItems(arrayOf("Маршрутизация", "Обновить конфигурации", "Проверить обновление приложения", "Настройки и журнал", "Купить конфигурацию", "Проверить все конфигурации")) { _, index ->
            when (index) {
                5 -> sweepAll()
                0 -> routingServers()
                1 -> lifecycleScope.launch {
                    feedback("Проверяем обновления конфигураций…")
                    val ordinary = try { ClientUpdates.refreshOrders() } catch (e: Exception) { e.message ?: "AmneziaWG: обновление не выполнено" }
                    // Each subscription separately: one unavailable source does not stop
                    // the others, and a running VPN is kept (its profile is never retired).
                    var count = 0; val failed = mutableListOf<String>()
                    for (source in withContext(Dispatchers.IO) { proxyStore.sources() }) {
                        try {
                            val body = withContext(Dispatchers.IO) { ProxySubscription.fetch(source) }
                            count += OfflineChanges.lock.withLock { withContext(Dispatchers.IO) { proxyStore.reconcileKeeping(source, body, ProxyVpnService.activeId ?: ProxyVpnService.requestedId) } }
                        } catch (_: Exception) { failed += (runCatching { java.net.URI(source.url).host }.getOrNull() ?: "подписка") }
                    }
                    feedback("$ordinary · Профилей подписок: $count" + if (failed.isEmpty()) "" else " · Не обновились: " + failed.joinToString(", ") + ". Прежние профили сохранены.")
                    listSignature = ""
                }
                2 -> ClientUpdates.offerUpdate(this)
                3 -> startActivity(Intent(this, SettingsActivity::class.java))
                4 -> open(ClientProtocol.BOT)
            }
        }.setNegativeButton("Закрыть", null).show()
    }
    private fun catalogSection(stored: String): String = if (stored == "INCY") "HAPP" else stored

    private fun chooseProfilesToDelete() {
        val section = selectedSection
        lifecycleScope.launch {
            try {
                val entries = withContext(Dispatchers.IO) {
                    if (section == "AMNEZIAWG") registry.records().map { it.getString("id") to it.getString("name") }
                    else proxyStore.catalog(ProxyProfile.Section.valueOf(section)).map { it.id to it.profile.name }
                }.sortedBy { it.second }
                if (entries.isEmpty()) { feedback("В этом разделе нет профилей"); return@launch }
                val checked = BooleanArray(entries.size)
                val dialog = MaterialAlertDialogBuilder(this@R013HomeActivity)
                    .setTitle("Удалить с этого устройства")
                    .setMultiChoiceItems(entries.map { it.second }.toTypedArray(), checked) { d, index, enabled ->
                        checked[index] = enabled
                        (d as androidx.appcompat.app.AlertDialog).getButton(-1).apply {
                            isEnabled = checked.any { it }
                            text = "Удалить (${checked.count { it }})"
                        }
                    }.setNegativeButton("Отмена", null)
                    .setPositiveButton("Удалить (0)") { _, _ ->
                        val ids = entries.filterIndexed { index, _ -> checked[index] }.map { it.first }
                        launchOffline {
                            val removed = registry.vault.edit { document ->
                                val records = document.getJSONObject(if (section == "AMNEZIAWG") "profiles" else "proxyProfiles")
                                ids.count { id -> records.remove(id) != null }
                            }
                            "Удалено профилей: $removed"
                        }
                    }.create()
                dialog.setOnShowListener { dialog.getButton(-1).isEnabled = false }
                dialog.show()
            } catch (_: Exception) { feedback("Не удалось загрузить список профилей") }
        }
    }

    private fun createAuto() {
        MaterialAlertDialogBuilder(this).setTitle("Создать режим Авто?")
            .setMessage("Используются 1–30 обычных профилей из этого приложения. После двух неудачных проверок подключения или подтверждённой задержки больше 1200 мс Авто выберет следующий. Ключи и настройки исходных профилей сохранятся. Существующий режим Авто будет заменён. При одном сервере резерва нет.")
            .setPositiveButton("Создать") { _, _ -> launchOffline { val name = registry.createAuto(); "Создан $name" } }.setNegativeButton("Отмена", null).show()
    }
    private fun launchOffline(action: () -> String) { lifecycleScope.launch {
        try { val message = OfflineChanges.apply(action); listSignature = ""; renderRows(); feedback(message) }
        catch (e: Exception) { feedback(e.message ?: "Изменение не выполнено. Прежние профили сохранены.") }
    } }
    private suspend fun renderRows(force: Boolean = false) {
        if (selectedSection != "AMNEZIAWG") { renderProxyRows(); return }
        val tunnels = Application.getTunnelManager().getTunnels().toList().sortedByDescending {
            it.name.replace('-', ' ').equals("Auto WG", ignoreCase = true)
        }
        val signature = tunnels.joinToString { it.name + it.state.toString() + it.connectionStatus.toString() } + connecting + applyingAutomatic + pings.toString()
        if (!force && signature == listSignature) return
        listSignature = signature; rows.removeAllViews(); countLabel.text = "Профили · ${tunnels.size}"
        allPing.isEnabled = tunnels.isNotEmpty() && batchJob?.isActive != true
        if (tunnels.isEmpty()) {
            rows.addView(text("Добавьте конфигурацию", 22, true).apply { gravity = Gravity.CENTER; setPadding(0, dp(40), 0, dp(8)) })
            rows.addView(text("Импортируйте .conf или ZIP, либо отсканируйте QR-код", 16).apply { gravity = Gravity.CENTER; setTextColor(color(R.color.r013_secondary)) })
            rows.addView(iconButton(R.drawable.ic_r013_add, "Добавить конфигурацию") { addMenu() }, LinearLayout.LayoutParams(dp(64), dp(64)).apply { gravity = Gravity.CENTER_HORIZONTAL; topMargin = dp(24) }); return
        }
        for (tunnel in tunnels) {
            val row = horizontal().apply { minimumHeight = dp(76); setPadding(dp(12), dp(10), dp(6), dp(10)); if (tunnel.state == Tunnel.State.UP) setBackgroundColor(color(R.color.r013_selected)) }
            val labels = vertical().apply { minimumHeight = dp(48); gravity = Gravity.CENTER_VERTICAL }
            labels.addView(text(tunnel.name, 18, true))
            if (registry.isAuto(tunnel.name)) labels.addView(text("Автоматический выбор", 12).apply { setTextColor(color(R.color.r013_secondary)) })
            if (tunnel.state == Tunnel.State.UP) labels.addView(text(if (tunnel.connectionStatus == ObservableTunnel.ConnectionStatus.CONNECTED) "Рукопожатие подтверждено" else "Проверяется соединение", 12).apply { setTextColor(color(R.color.r013_secondary)) })
            // Same contract as the iPhone client: tap switches, a 2 s hold opens settings.
            tapOrHold(row, "${tunnel.name}", { if (!connecting && !applyingAutomatic) connect(tunnel, tunnel.state != Tunnel.State.UP) }) { profileMenu(tunnel) }
            row.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
            val config = tunnel.getConfigAsync(); val fingerprint = ProfileRegistry.digest(config.toAwgQuickString())
            val measured = if (registry.isAuto(tunnel.name)) {
                currentMeasurement?.takeIf { it.first == currentIdentity && (Application.getBackend() as GoBackend).currentProfileName == tunnel.name }
            } else pings[tunnel.name]?.takeIf { it.first == fingerprint }
            val ping = text(if (measured == null) "—" else measured.second?.let { "$it мс" } ?: "н/д", 14).apply { gravity = Gravity.CENTER; minWidth = dp(56); setTextColor(color(R.color.r013_secondary)); contentDescription = "Пинг адреса ${tunnel.name}: $text" }
            row.addView(ping, LinearLayout.LayoutParams(-2, dp(48)).apply { marginStart = dp(8); marginEnd = dp(8) })
            val toggle = MaterialSwitch(this).apply {
                isChecked = tunnel.state == Tunnel.State.UP; isEnabled = !connecting && !applyingAutomatic; minimumWidth = dp(48); minimumHeight = dp(48)
                val states = arrayOf(intArrayOf(-android.R.attr.state_enabled), intArrayOf(android.R.attr.state_checked), intArrayOf())
                thumbTintList = ColorStateList(states, intArrayOf(color(R.color.r013_switch_disabled), color(R.color.r013_background), color(R.color.r013_text)))
                trackTintList = ColorStateList(states, intArrayOf(color(R.color.r013_separator), color(R.color.r013_accent), color(R.color.r013_selected)))
                trackDecorationTintList = ColorStateList(states, intArrayOf(color(R.color.r013_separator), color(R.color.r013_accent), color(R.color.r013_secondary)))
                contentDescription = "VPN ${tunnel.name}"; setOnCheckedChangeListener { _, checked -> connect(tunnel, checked) }
            }
            row.addView(toggle, LinearLayout.LayoutParams(-2, dp(48)))
            rows.addView(row)
            rows.addView(View(this).apply { setBackgroundColor(color(R.color.r013_separator)) }, LinearLayout.LayoutParams(-1, dp(1)))
        }
    }
    private fun details(tunnel: ObservableTunnel) {
        if (registry.isAuto(tunnel.name)) {
            val members = registry.members(tunnel.name)
            MaterialAlertDialogBuilder(this).setTitle(tunnel.name).setMessage(members.joinToString("\n") { it.first } + "\n\nСостав сохранён снимком. Чтобы изменить его после ручного редактирования профилей, пересоздайте Авто.")
                .setPositiveButton("Понятно", null).setNeutralButton("Действия") { _, _ -> profileMenu(tunnel) }.show()
        } else startActivity(Intent(this, MainActivity::class.java).putExtra("selected_tunnel", tunnel.name).putExtra("r013_detail_only", true))
    }
    private fun profileMenu(tunnel: ObservableTunnel) {
        MaterialAlertDialogBuilder(this).setTitle(tunnel.name).setItems(arrayOf("Сведения и настройки", "Переименовать", "Удалить")) { _, choice ->
            if (choice == 0) { details(tunnel); return@setItems }
            val index = choice - 1
            if (index == 0) askName("Переименовать профиль", tunnel.name) { name -> lifecycleScope.launch { try { tunnel.setNameAsync(name); listSignature = ""; renderRows() } catch (e: Exception) { feedback(e.message ?: "Не удалось переименовать") } } }
            else MaterialAlertDialogBuilder(this).setTitle("Удалить «${tunnel.name}»?").setMessage("Удаляется только профиль на этом устройстве. Доступ на сервере и срок не меняются.")
                .setPositiveButton("Удалить") { _, _ -> lifecycleScope.launch { try { tunnel.deleteAsync(); listSignature = ""; renderRows() } catch (e: Exception) { feedback(e.message ?: "Не удалось удалить") } } }.setNegativeButton("Отмена", null).show()
        }.show()
    }
    private fun askName(title: String, initial: String, accept: (String) -> Unit) {
        val input = TextInputEditText(this).apply { setText(initial); maxLines = 1; selectAll() }
        val wrapper = TextInputLayout(this).apply { hint = "Название"; setPadding(dp(20), dp(8), dp(20), 0); addView(input) }
        val dialog = MaterialAlertDialogBuilder(this).setTitle(title).setView(wrapper).setPositiveButton("Сохранить", null).setNegativeButton("Отмена", null).create()
        dialog.setOnShowListener { dialog.getButton(-1).setOnClickListener { val name = input.text.toString().trim(); if (!ProfileRegistry.validName(name)) wrapper.error = "От 1 до 64 букв, цифр, пробелов и обычных знаков" else { dialog.dismiss(); accept(name) } } }; dialog.show()
    }
    private fun connect(tunnel: ObservableTunnel, up: Boolean) {
        if (connecting || applyingAutomatic) return
        if (up) { val prepare = GoBackend.VpnService.prepare(this); if (prepare != null) { pendingTunnel = tunnel; permissionResult.launch(prepare); return } }
        connecting = true
        automaticToggle.isEnabled = false
        lifecycleScope.launch {
            try {
                renderRows(true)
                if (up) UnifiedAutoCoordinator.connect(this@R013HomeActivity, UnifiedAutoCoordinator.Candidate("AMNEZIAWG", tunnel.name))
                else { UnifiedAutoCoordinator.stop(); tunnel.setStateAsync(Tunnel.State.DOWN) }
            }
            catch (e: Exception) { feedback(e.message ?: "Не удалось изменить подключение") }
            finally { connecting = false; automaticToggle.isEnabled = true; listSignature = ""; renderCurrent(); renderRows() }
        }
    }
    /** Material1.11 deliberately ignores setChecked while disabled. Apply the
     * saved visual state synchronously on the main thread without enabling input
     * across a suspension point; this does not trigger the click listener. */
    private fun setAutomaticChecked(enabled: Boolean) {
        val inputEnabled=automaticToggle.isEnabled
        automaticToggle.isEnabled=true
        automaticToggle.isChecked=enabled
        automaticToggle.isEnabled=inputEnabled
    }
    private fun applyAutomatic(enabled: Boolean) {
        if (connecting || applyingAutomatic) return
        applyingAutomatic = true; automaticToggle.isEnabled = false
        lifecycleScope.launch {
            try {
                val backend = Application.getBackend() as GoBackend
                OfflineChanges.lock.withLock {
                    withContext(Dispatchers.IO) { registry.setAutomaticEnabled(enabled); backend.setAutomaticEnabled(enabled) }
                }
                listSignature = ""; renderCurrent(); renderRows()
            } catch (_: Exception) {
                feedback("Не удалось применить Авто. Повторите действие; активный VPN сохранён.")
                try { setAutomaticChecked(withContext(Dispatchers.IO) { registry.automaticEnabled() }) } catch (_: Exception) { }
            } finally { applyingAutomatic = false; automaticToggle.isEnabled = !connecting }
        }
    }
    private suspend fun renderCurrent() {
        if (selectedSection != "AMNEZIAWG") { renderProxyCurrent(); return }
        currentPing.setOnClickListener { pingCurrent() }
        currentPing.contentDescription = "Проверить пинг текущего сервера"
        val backend = Application.getBackend() as GoBackend
        routingDetails.text = backend.russianRoutingStatus
        val snapshot = withContext(Dispatchers.IO) {
            val live = backend.connectionView()
            val profile = live.profile(); val config = live.config(); val member = live.member()
            val statistics = live.statistics()
            val hs = statistics?.peers()?.mapNotNull { statistics.peer(it)?.latestHandshakeEpochMillis() }?.maxOrNull()?.takeIf { it > 0 && it <= System.currentTimeMillis() + 60_000 }
            val endpoints = config?.peers?.mapNotNull { it.endpoint.orElse(null)?.toString() }.orEmpty()
            val host = config?.peers?.firstOrNull()?.endpoint?.orElse(null)?.host
            Current(profile, member, endpoints, host, statistics?.takeIf { it.peers().isNotEmpty() }?.totalRx(), statistics?.takeIf { it.peers().isNotEmpty() }?.totalTx(), hs, live.revision(), live.hourlySummary())
        }
        val identity = "${snapshot.profile}|${snapshot.member}|${snapshot.endpoints}|${snapshot.revision}"
        if (identity != currentIdentity) { currentIdentity = identity; currentHost = snapshot.host; pingJob?.cancel(); currentMeasurement = null; listSignature = ""; currentPing.text = ""; currentPing.icon = getDrawable(R.drawable.ic_r013_ping) }
        summaryTitle.text = snapshot.member ?: snapshot.profile ?: "VPN отключён"
        val chosen = Application.getTunnelManager().getTunnels().toList().firstOrNull { it.name == snapshot.profile }
            ?: Application.getTunnelManager().getTunnels().firstOrNull()
        val serviceMode = chosen?.let { tunnel -> withContext(Dispatchers.IO) {
            runCatching {
                val doc = registry.vault.read()
                val records = doc.getJSONObject("profiles")
                val record = records.keys().asSequence().map { records.getJSONObject(it) }.singleOrNull { it.getString("name") == tunnel.name }
                record?.let { ServiceRoutingStore.read(doc, ApplicationRoutingStore.reference("AMNEZIAWG", it.getString("id"))).mode }
            }.getOrNull()
        } }
        if (serviceMode == "only") routingDetails.text = "VPN только для выбранных сервисов IPv4 · DNS профиля через VPN"
        if (serviceMode == "bypass") routingDetails.text = "Выбранные сервисы IPv4 без VPN · DNS профиля через VPN"
        currentPower.isEnabled = chosen != null && !connecting && !applyingAutomatic
        currentPower.contentDescription = if (chosen?.state == Tunnel.State.UP) "Отключить VPN" else "Подключить VPN"
        currentPower.setOnClickListener { chosen?.let { connect(it, it.state != Tunnel.State.UP) } }
        currentPing.isEnabled = snapshot.host != null && pingJob?.isActive != true
        if (snapshot.profile == null) trafficSampler.reset()
        summaryDetails.text = if (snapshot.profile == null) "Выберите профиль ниже" else buildString {
            if (snapshot.member != null) append("${snapshot.profile} · ")
            append(if (snapshot.host == null) "Подключение к серверу…" else if (snapshot.handshake != null) "Рукопожатие подтверждено" else "VPN запущен · рукопожатие не подтверждено")
            if (snapshot.endpoints.isNotEmpty()) append("\n" + snapshot.endpoints.joinToString(", "))
            append(trafficLines("awg:$identity", snapshot.received, snapshot.sent))
            currentMeasurement?.takeIf { it.first == currentIdentity }?.let { append(it.second?.let { ms -> "\nПинг адреса: $ms мс" } ?: "\nПинг адреса недоступен") }
            snapshot.handshake?.let { append("\nРукопожатие: ${DateFormat.getTimeInstance(DateFormat.MEDIUM).format(Date(it))}") }
            snapshot.hourly?.let { append("\n$it") }
        }
    }
    private suspend fun renderProxyCurrent() {
        val section = ProxyProfile.Section.valueOf(selectedSection)
        val records = withContext(Dispatchers.IO) { proxyStore.catalog(section) }
        val active = ProxyVpnService.activeId
        val requested = ProxyVpnService.requestedId
        val record = records.firstOrNull { it.id == active || it.id == requested }
            ?: records.firstOrNull { it.id == selectedProxy[section.name] } ?: records.firstOrNull()
        val identity = "proxy:${section.name}:${record?.id}:${ProxyVpnService.trafficRevision()}"
        if (identity != currentIdentity) {
            currentIdentity = identity; currentHost = record?.profile?.host
            pingJob?.cancel(); currentMeasurement = null; trafficSampler.reset()
            currentPing.text = ""; currentPing.icon = getDrawable(R.drawable.ic_r013_ping)
        }
        val ownsActive = record != null && record.id == active
        val ownsRequested = record != null && record.id == requested
        val stats = if (ownsActive) withContext(Dispatchers.IO) { ProxyVpnService.statistics() } else null
        if (!ownsActive) trafficSampler.reset()
        summaryTitle.text = record?.profile?.name ?: UnifiedAutoCoordinator.label(section.name)
        summaryDetails.text = if (record == null) "Добавьте конфигурацию" else buildString {
            append(if (ownsActive) UnifiedAutoCoordinator.status ?: "VPN запущен" else if (ownsRequested) "Подключение…" else "VPN выключен")
            if (ownsActive) append(trafficLines(identity, stats?.let { counter(it, "rx") }, stats?.let { counter(it, "tx") }))
            currentMeasurement?.takeIf { it.first == identity }?.let { append(it.second?.let { ms -> "\nПинг адреса: $ms мс" } ?: "\nПинг адреса недоступен") }
        }
        val rules = record?.let { withContext(Dispatchers.IO) { ProxyRouting.effective(registry.vault, it.profile.section.name, it.id) } }
        routingDetails.text = when (rules?.mode) {
            "only" -> "VPN только для выбранных приложений · ${rules.packages.size}"
            "except" -> "Выбранные приложения без VPN · ${rules.packages.size}"
            else -> if (rules?.russianDirect == true && android.os.Build.VERSION.SDK_INT >= 33) "Российские IP-сети — напрямую; остальные — через VPN" else if (record != null) "Все IP-сети — через VPN" else ""
        }
        val serviceMode = record?.let { withContext(Dispatchers.IO) {
            runCatching { ServiceRoutingStore.read(registry.vault.read(), ApplicationRoutingStore.reference(it.profile.section.name, it.id)).mode }.getOrNull()
        } }
        val appSuffix = if (rules?.mode == "only" || rules?.mode == "except") "\n${routingDetails.text}" else ""
        if (serviceMode == "only") routingDetails.text = "VPN только для выбранных сервисов IPv4 · DNS профиля через VPN$appSuffix"
        if (serviceMode == "bypass") routingDetails.text = "Выбранные сервисы IPv4 без VPN · DNS профиля через VPN$appSuffix"
        currentPower.isEnabled = record != null && (!UnifiedAutoCoordinator.busy || ownsActive || ownsRequested)
        currentPower.contentDescription = if (ownsActive || ownsRequested) "Отключить VPN" else "Подключить VPN"
        currentPower.setOnClickListener { record?.let { toggleProxy(it.id, section) } }
        currentPing.isEnabled = record != null && pingJob?.isActive != true
        currentPing.contentDescription = "Проверить пинг текущего сервера"
        currentPing.setOnClickListener { pingCurrent() }
    }
    private fun toggleProxy(id: String, section: ProxyProfile.Section) {
        selectedProxy[section.name] = id
        if (ProxyVpnService.activeId == id || ProxyVpnService.requestedId == id) lifecycleScope.launch {
            try { UnifiedAutoCoordinator.stop(); listSignature = ""; renderCurrent(); renderRows(true) }
            catch (_: Exception) { feedback("Не удалось завершить подключение. Повторите действие.") }
        } else connectProxy(id)
    }
    private fun proxyAddMenu() {
        MaterialAlertDialogBuilder(this).setTitle("Добавить · ${UnifiedAutoCoordinator.label(selectedSection)}")
            .setItems(arrayOf("Вставить конфигурацию или подписку", "Импортировать файл", "Купить конфигурацию", "Сканировать QR")) { _, choice ->
                when(choice) {
                    0 -> showProxyInput(ProxyProfile.Section.valueOf(selectedSection))
                    1 -> fileResult.launch(arrayOf("text/*", "application/json", "application/octet-stream", "application/zip", "application/x-zip-compressed"))
                    2 -> open(ClientProtocol.BOT)
                    3 -> qrResult.launch(ScanOptions().setOrientationLocked(false).setBeepEnabled(false).setPrompt("Конфигурация VLESS"))
                }
            }.show()
    }
    private fun handlePanelSystemLink(value: String): Boolean {
        if (PanelSystemLinks.isWire(value)) {
            lifecycleScope.launch {
                try {
                    val (name, config) = withContext(Dispatchers.IO) {
                        val (label, text) = PanelSystemLinks.wire(value)
                        label to ProfileRegistry.parse(text)
                    }
                    askName("Сохранить в AmneziaWG", name) { chosen ->
                        launchOffline { registry.create(chosen, config); "Профиль добавлен в AmneziaWG" }
                    }
                } catch (_: Exception) { feedback("Не удалось прочитать профиль WireGuard или AmneziaWG") }
            }
            return true
        }
        if (!PanelSystemLinks.isTelegram(value)) return false
        val link = runCatching { PanelSystemLinks.telegram(value) }.getOrNull()
        if (link == null) { feedback("Некорректная ссылка Telegram"); return true }
        MaterialAlertDialogBuilder(this).setTitle("Открыть прокси в Telegram?")
            .setMessage("Этот прокси применяется к соединению Telegram. Telegram получит адрес и параметры подключения.")
            .setNegativeButton("Отмена", null).setPositiveButton("Открыть Telegram") { _, _ ->
                val blocked = listOf("org.telegram.messenger", "org.telegram.messenger.web").none { app ->
                    try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)).setPackage(app)); true }
                    catch (_: android.content.ActivityNotFoundException) { false }
                    catch (_: SecurityException) { false }
                }
                if (blocked) feedback("Telegram не установлен")
            }.show()
        return true
    }
    private fun showProxyInput(section:ProxyProfile.Section, initial:String="") {
        val input=TextInputEditText(this).apply {
            hint="Ключ или HTTPS-ссылка подписки";minLines=4;maxLines=8;setText(initial)
            inputType=android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE
            isSaveEnabled=false
        }
        val box=vertical().apply { setPadding(dp(20),dp(8),dp(20),0);addView(input) }
        val dialog=MaterialAlertDialogBuilder(this).setTitle("Добавить · ${UnifiedAutoCoordinator.label(section.name)}")
            .setView(box).setPositiveButton("Загрузить конфигурацию",null).setNeutralButton("Из буфера",null).setNegativeButton("Отмена",null).create()
        importDialog=dialog
        dialog.setOnDismissListener { if(importDialog===dialog) importDialog=null }
        dialog.setOnShowListener {
            dialog.getButton(android.content.DialogInterface.BUTTON_NEUTRAL).setOnClickListener {
                val clipboard=getSystemService(android.content.ClipboardManager::class.java)
                val value=clipboard.primaryClip?.getItemAt(0)?.text?.toString()
                if(value==null || value.toByteArray(Charsets.UTF_8).size>8_388_608) feedback("В буфере нет подходящего ключа")
                else input.setText(value)
            }
            dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).setOnClickListener {
                val value=input.text.toString().trim()
                if(handlePanelSystemLink(value)) { dialog.dismiss();return@setOnClickListener }
                if(value.isBlank()) { input.error="Вставьте ключ или ссылку";return@setOnClickListener }
                input.error=null;input.clearFocus()
                getSystemService(android.view.inputmethod.InputMethodManager::class.java).hideSoftInputFromWindow(input.windowToken,0)
                dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).isEnabled=false
                dialog.getButton(android.content.DialogInterface.BUTTON_NEUTRAL).isEnabled=false;input.isEnabled=false
                lifecycleScope.launch {
                    try {
                        val count=OfflineChanges.apply {
                            val text=ProxySubscription.normalizeInput(value)
                            if(text.startsWith("https://",true)) {
                                val source=proxyStore.source(section,text);proxyStore.reconcile(source,ProxySubscription.fetch(source))
                            } else proxyStore.importText(section,text).size
                        }
                        dialog.dismiss();listSignature="";renderRows();feedback("Добавлено профилей: $count")
                    } catch(_:Exception) { input.error="Не удалось загрузить. Проверьте формат, срок ссылки и привязку устройства. Текст сохранён." }
                    finally { if(dialog.isShowing) {
                        dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).isEnabled=true
                        dialog.getButton(android.content.DialogInterface.BUTTON_NEUTRAL).isEnabled=true;input.isEnabled=true
                    } }
                }
            }
        }
        dialog.show()
        dialog.window?.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE or android.view.WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN)
    }
    private suspend fun renderProxyRows() {
        val section = ProxyProfile.Section.valueOf(selectedSection)
        val records = withContext(Dispatchers.IO) { proxyStore.catalog(section) }
        val signature = selectedSection + records.joinToString { it.id } + ProxyVpnService.activeId + ProxyVpnService.requestedId + UnifiedAutoCoordinator.busy
        allPing.isEnabled = records.isNotEmpty() && batchJob?.isActive != true
        if (listSignature == signature) return
        listSignature = signature; rows.removeAllViews(); countLabel.text = "${UnifiedAutoCoordinator.label(selectedSection)} · ${records.size}"
        if (records.isEmpty()) rows.addView(button("Добавить свою конфигурацию") { proxyAddMenu() })
        for (record in records) {
            val active = ProxyVpnService.activeId == record.id || ProxyVpnService.requestedId == record.id
            val enabled = !UnifiedAutoCoordinator.busy || active
            val row = horizontal().apply {
                tag = "vpn013.proxy.body.${record.id}"; minimumHeight = dp(76); setPadding(dp(12), dp(10), dp(6), dp(10)); isEnabled = enabled
                if (ProxyVpnService.activeId == record.id) setBackgroundColor(color(R.color.r013_selected))
            }
            val labels = vertical().apply { minimumHeight = dp(48); gravity = Gravity.CENTER_VERTICAL }
            labels.addView(text(record.profile.name, 18, true))
            val status = if (ProxyVpnService.activeId == record.id && record.profile.members.isNotEmpty()) "VPN запущен · " + (ProxyVpnService.activeMember ?: "") else if (ProxyVpnService.activeId == record.id) "VPN запущен" else if (ProxyVpnService.requestedId == record.id) "Подключение…" else "VPN выключен"
            labels.addView(text(status, 12).apply { setTextColor(color(R.color.r013_secondary)) })
            row.addView(labels, LinearLayout.LayoutParams(0, -2, 1f))
            val measured = pings["proxy:${record.id}"]?.takeIf { it.first == record.profile.host }
            row.addView(text(measured?.let { it.second?.let { ms -> "$ms мс" } ?: "н/д" } ?: "—", 14).apply {
                gravity = Gravity.CENTER; minWidth = dp(56); setTextColor(color(R.color.r013_secondary))
                contentDescription = measured?.let { "Задержка: " + (it.second?.let { ms -> "$ms мс" } ?: "нет ответа") } ?: "Задержка ещё не измерена"
            }, LinearLayout.LayoutParams(-2, dp(48)).apply { marginStart = dp(8); marginEnd = dp(8) })
            val toggle = MaterialSwitch(this).apply {
                tag = "vpn013.proxy.globe.${record.id}"; isChecked = active; isEnabled = enabled; minimumWidth = dp(48); minimumHeight = dp(48)
                val states = arrayOf(intArrayOf(-android.R.attr.state_enabled), intArrayOf(android.R.attr.state_checked), intArrayOf())
                thumbTintList = ColorStateList(states, intArrayOf(color(R.color.r013_switch_disabled), color(R.color.r013_background), color(R.color.r013_text)))
                trackTintList = ColorStateList(states, intArrayOf(color(R.color.r013_separator), color(R.color.r013_accent), color(R.color.r013_selected)))
                trackDecorationTintList = ColorStateList(states, intArrayOf(color(R.color.r013_separator), color(R.color.r013_accent), color(R.color.r013_secondary)))
                contentDescription = "VPN ${record.profile.name}"
                setOnClickListener { isChecked = active; toggleProxy(record.id, section) }
            }
            row.addView(toggle, LinearLayout.LayoutParams(-2, dp(48)))
            tapOrHold(row, record.profile.name, { if (row.isEnabled) toggleProxy(record.id, section) }) { proxyDetails(record) }
            rows.addView(row)
            rows.addView(View(this).apply { setBackgroundColor(color(R.color.r013_separator)) }, LinearLayout.LayoutParams(-1, dp(1)))
        }
    }
    private fun proxyDetails(record: ProxyRegistry.Record) {
        MaterialAlertDialogBuilder(this).setTitle(record.profile.name)
            .setMessage("${UnifiedAutoCoordinator.label(record.profile.section.name)}\n${record.profile.host}:${record.profile.port}\n" +
                "Протокол: ${if (record.profile.isHysteria) "Hysteria 2 · QUIC" else "${record.profile.protocol.uppercase()} · ${record.profile.transport.uppercase()}"} · ${if (record.profile.security == "reality") "Reality" else record.profile.security.uppercase()}" +
                (if (record.profile.options["flow"] == "xtls-rprx-vision") " · Vision" else "") +
                "\nМаскировка: ${record.profile.serverName.ifEmpty { "—" }}")
            .setPositiveButton("Маршрутизация") { _, _ -> proxyApplications(record) }
            .setNeutralButton("Удалить") { _, _ -> launchOffline { proxyStore.delete(record.id); "Профиль удалён" } }
            .setNegativeButton("Закрыть", null).create().apply {
                setOnShowListener { window?.decorView?.tag = "vpn013.proxy.configuration.${record.id}" }
            }.show()
    }
    private fun connectProxy(id: String) {
        val permission = android.net.VpnService.prepare(this)
        if (permission != null) { pendingProxy = id; proxyPermission.launch(permission); return }
        val record = ProxyProfile.Section.values().flatMap { proxyStore.list(it) }.singleOrNull { it.id == id } ?: return
        UnifiedAutoCoordinator.connect(this, UnifiedAutoCoordinator.Candidate(record.profile.section.name, id))
        listSignature = ""
    }
    private fun proxyApplications(record: ProxyRegistry.Record) {
        applicationRouting(record.profile.section.name, setOf(record.id))
    }
    private fun routingServers() {
        val section = selectedSection
        lifecycleScope.launch {
            try {
                val entries = withContext(Dispatchers.IO) {
                    if (section == "AMNEZIAWG") registry.records().map { ApplicationRoutingUI.Server(it.getString("id"), it.getString("name")) }
                    else proxyStore.catalog(ProxyProfile.Section.valueOf(section)).map { ApplicationRoutingUI.Server(it.id, it.profile.name) }
                }.sortedBy { it.title }
                if (entries.isEmpty()) feedback("Сначала добавьте конфигурацию в этот раздел")
                else ApplicationRoutingUI.servers(this@R013HomeActivity, section, entries) { ids -> serviceRouting(section, ids) }
            } catch (_: Exception) { feedback("Не удалось открыть список серверов. Прежние правила сохранены.") }
        }
    }
    private fun storedGroups(document: org.json.JSONObject, section: String, ids: Set<String>): Map<String, List<String>> {
        if (section != "HAPP") return mapOf(section to ids.toList())
        val profiles = document.getJSONObject("proxyProfiles")
        return ids.groupBy { id ->
            profiles.getJSONObject(id).getString("section").also { check(catalogSection(it) == section) }
        }
    }

    private fun serviceRouting(section: String, ids: Set<String>) {
        lifecycleScope.launch {
            try {
                val catalog = withContext(Dispatchers.IO) { ServiceRoutingCatalog.shared(this@R013HomeActivity) }
                val previous = withContext(Dispatchers.IO) {
                    val document = registry.vault.read()
                    storedGroups(document, section, ids).flatMap { (kind, members) ->
                        members.map { ServiceRoutingStore.read(document, ApplicationRoutingStore.reference(kind, it)) }
                    }.distinct()
                        .singleOrNull() ?: ServiceRoutingCatalog.Selection()
                }
                ServiceRoutingUI.edit(this@R013HomeActivity, catalog, previous, { applicationRouting(section, ids) }) { selection, close ->
                    lifecycleScope.launch {
                        try {
                            OfflineChanges.apply {
                                storedGroups(registry.vault.read(), section, ids).forEach { (kind, members) ->
                                    ServiceRoutingStore.save(registry.vault, kind, members.toSet(), selection, catalog)
                                }
                            }
                            close(); listSignature = ""; renderCurrent()
                            feedback("Правила сохранены для серверов: ${ids.size}. Они применяются при следующем подключении.")
                        } catch (error: Exception) { feedback(error.message ?: "Прежние правила сохранены. Повторите действие.") }
                    }
                }
            } catch (_: Exception) { feedback("Не удалось открыть каталог сервисов. Прежние правила сохранены.") }
        }
    }
    private fun applicationRouting(section: String, ids: Set<String>) {
        lifecycleScope.launch {
            try {
                val previous = withContext(Dispatchers.IO) {
                    val document = registry.vault.read()
                    storedGroups(document, section, ids).flatMap { (kind, members) ->
                        members.map { ApplicationRoutingStore.read(document, ApplicationRoutingStore.reference(kind, it)) }
                    }.distinct()
                        .singleOrNull() ?: ApplicationRoutingStore.Selection()
                }
                ApplicationRoutingUI.edit(this@R013HomeActivity, previous) { selection, close ->
                    lifecycleScope.launch {
                        try {
                            OfflineChanges.apply {
                                storedGroups(registry.vault.read(), section, ids).forEach { (kind, members) ->
                                    ApplicationRoutingStore.save(registry.vault, kind, members.toSet(), selection)
                                }
                            }
                            close(); listSignature = ""; renderCurrent()
                            feedback("Правила сохранены для серверов: ${ids.size}. Они применяются при следующем подключении.")
                        } catch (error: Exception) { feedback(error.message ?: "Прежние правила сохранены. Повторите действие.") }
                    }
                }
            } catch (_: Exception) { feedback("Не удалось открыть маршрутизацию. Прежние правила сохранены.") }
        }
    }
    private data class Current(val profile: String?, val member: String?, val endpoints: List<String>, val host: String?, val received: Long?, val sent: Long?, val handshake: Long?, val revision: Long, val hourly: String?)
    private fun pingCurrent() {
        val host = currentHost ?: return; val identity = currentIdentity
        if (pingJob?.isActive == true) return
        currentPing.isEnabled = false; currentPing.text = "…"; currentPing.icon = null
        pingJob = lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) { try { EndpointPing.measure(host) } catch (_: Exception) { null } }
            if (identity == currentIdentity) { currentMeasurement = identity to result; listSignature = ""; currentPing.text = ""; currentPing.icon = getDrawable(R.drawable.ic_r013_ping); currentPing.isEnabled = true
                feedback(result?.let { "Пинг текущего адреса: $it мс" } ?: "ICMP-ответ не получен. Это не доказывает отказ VPN.")
                renderCurrent() }
        }
    }
    private fun pingAll() {
        if (batchJob?.isActive == true) return
        if (selectedSection != "AMNEZIAWG") { pingProxyServers(); return }
        allPing.isEnabled = false; allPing.text = "Проверяем…"
        batchJob = lifecycleScope.launch {
            val limit = Semaphore(4)
            try { Application.getTunnelManager().getTunnels().toList().filter { !registry.isAuto(it.name) }.map { tunnel -> async {
                val config = tunnel.getConfigAsync(); val fingerprint = ProfileRegistry.digest(config.toAwgQuickString())
                val host = config.peers.firstOrNull()?.endpoint?.orElse(null)?.host
                val result = limit.withPermit { withContext(Dispatchers.IO) { try { host?.let { EndpointPing.measure(it) } } catch (_: Exception) { null } } }
                if (registry.names().contains(tunnel.name) && ProfileRegistry.digest(registry.config(tunnel.name).toAwgQuickString()) == fingerprint) pings[tunnel.name] = fingerprint to result
            } }.awaitAll(); renderRows(true)
            } finally { allPing.text = "Проверить пинг"; allPing.isEnabled = true }
        }
    }
    private fun pingProxyServers() {
        val section = ProxyProfile.Section.valueOf(selectedSection)
        allPing.isEnabled = false; allPing.text = "Проверяем…"
        batchJob = lifecycleScope.launch {
            val limit = Semaphore(4)
            try {
                val records = withContext(Dispatchers.IO) { proxyStore.catalog(section) }
                records.map { record -> async {
                    val result = limit.withPermit { withContext(Dispatchers.IO) { runCatching { EndpointPing.measure(record.profile.host) }.getOrNull() } }
                    pings["proxy:${record.id}"] = record.profile.host to result
                } }.awaitAll()
                if (selectedSection == section.name) {
                    val selected = records.firstOrNull { it.id == selectedProxy[section.name] || it.id == ProxyVpnService.activeId } ?: records.firstOrNull()
                    selected?.let { record -> pings["proxy:${record.id}"]?.takeIf { it.first == currentHost }?.let { currentMeasurement = currentIdentity to it.second } }
                    renderCurrent()
                }
            } finally { allPing.text = "Проверить пинг"; listSignature = ""; renderRows(true) }
        }
    }
    private fun counter(stats: org.json.JSONObject, key: String): Long? {
        val value = when (val raw = stats.opt(key)) { is Long -> raw; is Int -> raw.toLong(); else -> null }
        return value?.takeIf { it >= 0 }
    }
    private fun trafficLines(identity: String, received: Long?, sent: Long?): String {
        val rate = trafficSampler.sample(identity, android.os.SystemClock.elapsedRealtimeNanos() / 1_000_000_000.0, received, sent)
        if (received == null && sent == null) return "\nСтатистика VPN пока недоступна"
        return "\nСкорость: ↓ ${TrafficDisplay.speed(rate?.received)} · ↑ ${TrafficDisplay.speed(rate?.sent)}" +
            "\nВсего: ↓ ${TrafficDisplay.amount(received)} · ↑ ${TrafficDisplay.amount(sent)}"
    }
    private fun color(id: Int) = getColor(id)
    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
    private fun vertical() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
    private fun horizontal() = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
    private fun text(value: String, size: Int, bold: Boolean = false) = TextView(this).apply { text = value; textSize = size.toFloat(); setTextColor(color(R.color.r013_text)); if (bold) setTypeface(typeface, Typeface.BOLD) }
    private fun button(label: String, action: () -> Unit) = MaterialButton(this, null, com.google.android.material.R.attr.borderlessButtonStyle).apply { text = label; isAllCaps = false; minHeight = dp(48); setOnClickListener { action() } }
    private var sweepJob: Job? = null
    /**
     * Real end-to-end check of every saved configuration, one at a time: start
     * it, fetch the exit address and 1 MB through it, stop it. Nothing is
     * created or edited; the report is shared only on an explicit tap.
     */
    private fun sweepAll() { lifecycleScope.launch { sweepAllChecked() } }
    private suspend fun sweepAllChecked() {
        val running = withContext(Dispatchers.IO) { Application.getBackend().runningTunnelNames.isNotEmpty() }
        if (running || ProxyVpnService.activeId != null || ProxyVpnService.requestedId != null) {
            MaterialAlertDialogBuilder(this).setTitle("Сначала выключите VPN").setMessage("Проверка включает конфигурации по очереди и не может начаться, пока работает подключение.").setPositiveButton("Понятно", null).show(); return
        }
        if (android.net.VpnService.prepare(this) != null) { feedback("Сначала подключите любую конфигурацию один раз и разрешите VPN, затем повторите проверку."); return }
        val log = text("Подготовка…", 14).apply { setPadding(dp(20), dp(12), dp(20), dp(12)) }
        val lines = mutableListOf<String>()
        val dialog = MaterialAlertDialogBuilder(this).setTitle("Проверка конфигураций").setView(ScrollView(this).apply { addView(log) })
            .setNegativeButton("Остановить", null).setPositiveButton("Отправить отчёт", null).setCancelable(false).create()
        dialog.setOnShowListener {
            dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).apply { isEnabled = false; setOnClickListener {
                startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, "Проверка конфигураций VPN013\n" + lines.joinToString("\n")), "Отправить отчёт"))
            } }
            dialog.getButton(android.content.DialogInterface.BUTTON_NEGATIVE).setOnClickListener {
                if (sweepJob?.isActive == true) { sweepJob?.cancel(); log.append("\nОстанавливаем…") } else dialog.dismiss()
            }
        }
        dialog.show(); window.addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        sweepJob = lifecycleScope.launch {
            try {
                val tunnels = Application.getTunnelManager().getTunnels().toList().filter { !registry.isAuto(it.name) }
                val proxies = withContext(Dispatchers.IO) { ProxyProfile.Section.values().flatMap { section -> proxyStore.list(section).map { section to it } } }
                val total = tunnels.size + proxies.size; var done = 0
                suspend fun record(label: String, started: Boolean) {
                    done++
                    val result = if (!started) "не подключилось" else withContext(Dispatchers.IO) { measureThroughTunnel() }
                    lines += "$label: $result"; log.text = "Проверено $done из $total\n\n" + lines.joinToString("\n")
                }
                for (tunnel in tunnels) {
                    log.text = "Проверяем ${done + 1} из $total: AmneziaWG · ${tunnel.name}\n\n" + lines.joinToString("\n")
                    val started = try { tunnel.setStateAsync(Tunnel.State.UP); waitFor(25_000) { tunnel.state == Tunnel.State.UP } } catch (_: Exception) { false }
                    if (started) delay(1500)
                    record("AmneziaWG · ${tunnel.name}", started)
                    try { tunnel.setStateAsync(Tunnel.State.DOWN) } catch (_: Exception) { }
                    waitFor(15_000) { tunnel.state != Tunnel.State.UP }; delay(800)
                }
                for ((section, proxy) in proxies) {
                    val label = UnifiedAutoCoordinator.label(section.name) + " · " + proxy.profile.name
                    log.text = "Проверяем ${done + 1} из $total: $label\n\n" + lines.joinToString("\n")
                    UnifiedAutoCoordinator.connect(this@R013HomeActivity, UnifiedAutoCoordinator.Candidate(section.name, proxy.id))
                    val started = waitFor(25_000) { ProxyVpnService.activeId == proxy.id }
                    if (started) delay(1500)
                    record(label, started)
                    try { UnifiedAutoCoordinator.stop() } catch (_: Exception) { }
                    waitFor(15_000) { ProxyVpnService.activeId == null && ProxyVpnService.requestedId == null }; delay(800)
                }
                val ok = lines.count { it.contains("трафик есть") }
                log.text = "Проверка завершена. Трафик есть: $ok из $total\n\n" + lines.joinToString("\n")
            } catch (_: kotlinx.coroutines.CancellationException) {
                log.text = "Проверка остановлена\n\n" + lines.joinToString("\n")
                withContext(kotlinx.coroutines.NonCancellable) { try { UnifiedAutoCoordinator.stop() } catch (_: Exception) { } }
            } finally {
                window.clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                if (dialog.isShowing) { dialog.getButton(android.content.DialogInterface.BUTTON_POSITIVE).isEnabled = lines.isNotEmpty(); dialog.getButton(android.content.DialogInterface.BUTTON_NEGATIVE).text = "Закрыть" }
                listSignature = ""; renderRows(true)
            }
        }
    }
    private suspend fun waitFor(millis: Long, condition: () -> Boolean): Boolean {
        val deadline = System.currentTimeMillis() + millis
        while (System.currentTimeMillis() < deadline) { if (condition()) return true; delay(500) }
        return condition()
    }
    /** Exit address and 1 MB over HTTPS through the active tunnel; no cookies or stored data. */
    private fun measureThroughTunnel(): String {
        fun get(url: String, limit: Int): Pair<Int, ByteArray> {
            val connection = java.net.URL(url).openConnection() as javax.net.ssl.HttpsURLConnection
            connection.connectTimeout = 10_000; connection.readTimeout = 15_000; connection.useCaches = false
            return try {
                val code = connection.responseCode
                val out = java.io.ByteArrayOutputStream(); val buffer = ByteArray(16_384)
                connection.inputStream.use { input -> while (out.size() < limit) { val n = input.read(buffer, 0, minOf(buffer.size, limit - out.size())); if (n < 0) break; out.write(buffer, 0, n) } }
                code to out.toByteArray()
            } finally { connection.disconnect() }
        }
        return try {
            val started = System.currentTimeMillis()
            val (code, body) = get("https://api.ipify.org", 64)
            val ip = String(body).trim()
            if (code != 200 || !ip.matches(Regex("^[0-9a-fA-F:.]{3,45}$"))) return "подключено, трафика нет"
            val latency = System.currentTimeMillis() - started
            val downloadStart = System.currentTimeMillis()
            val speed = try { val (status, data) = get("https://speed.cloudflare.com/__down?bytes=1000000", 1_100_000)
                if (status == 200 && data.size >= 900_000) String.format(java.util.Locale.ROOT, "%.1f Мбит/с", data.size * 8.0 / ((System.currentTimeMillis() - downloadStart).coerceAtLeast(1)) / 1000.0) else "загрузка 1 МБ не прошла"
            } catch (_: Exception) { "загрузка 1 МБ не прошла" }
            "трафик есть · IP $ip · ответ $latency мс · $speed"
        } catch (_: Exception) { "подключено, трафика нет" }
    }
    /** A tap runs [onTap]; a still hold of [HOLD_MILLIS] runs [onHold]. TalkBack gets the same as a named action. */
    private fun tapOrHold(view: View, name: String, onTap: () -> Unit, onHold: () -> Unit) {
        val slop = android.view.ViewConfiguration.get(this).scaledTouchSlop
        var startX = 0f; var startY = 0f; var held = false; var moved = false
        val hold = Runnable { held = true; view.performHapticFeedback(android.view.HapticFeedbackConstants.LONG_PRESS); onHold() }
        view.isClickable = true
        view.setOnClickListener { onTap() }
        view.contentDescription = "$name. Касание включает или выключает. Удерживайте 2 секунды, чтобы открыть настройки."
        ViewCompat.addAccessibilityAction(view, "Настройки сервера") { _, _ -> onHold(); true }
        view.setOnTouchListener { v, event ->
            when (event.actionMasked) {
                android.view.MotionEvent.ACTION_DOWN -> { startX = event.x; startY = event.y; held = false; moved = false; v.isPressed = true; v.postDelayed(hold, HOLD_MILLIS) }
                android.view.MotionEvent.ACTION_MOVE -> if (!moved && (kotlin.math.abs(event.x - startX) > slop || kotlin.math.abs(event.y - startY) > slop)) { moved = true; v.isPressed = false; v.removeCallbacks(hold) }
                android.view.MotionEvent.ACTION_UP -> { v.removeCallbacks(hold); v.isPressed = false; if (!held && !moved && v.isEnabled) v.performClick() }
                android.view.MotionEvent.ACTION_CANCEL -> { v.removeCallbacks(hold); v.isPressed = false }
            }
            true
        }
    }
    private fun iconButton(resource: Int, description: String, action: () -> Unit) = button("") { action() }.apply { icon = getDrawable(resource); iconSize = dp(24); iconPadding = 0; insetTop = 0; insetBottom = 0; setPadding(dp(12), dp(12), dp(12), dp(12)); contentDescription = description; minimumWidth = dp(48) }
    private fun feedback(message: String) { Snackbar.make(root, message, Snackbar.LENGTH_LONG).setTextMaxLines(6).show() }
    private fun open(url: String) { try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: Exception) { feedback("Не удалось открыть ссылку. Установите браузер или Telegram.") } }
}


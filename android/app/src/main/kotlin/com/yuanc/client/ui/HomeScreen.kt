package com.yuanc.client.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.yuanc.client.core.pairing.PairingFile
import com.yuanc.client.core.pairing.PairingFormatException
import com.yuanc.client.core.storage.StoredPairingUnreadableException
import com.yuanc.client.pairing.PairingRepository
import com.yuanc.client.pairing.PairingSaveException
import java.io.IOException
import java.security.GeneralSecurityException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun HomeScreen(repository: PairingRepository) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var pairing by remember { mutableStateOf<PairingFile?>(null) }
    var unreadable by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(true) }
    LaunchedEffect(repository) {
        try { pairing = withContext(Dispatchers.IO) { repository.load() } }
        catch (_: StoredPairingUnreadableException) { unreadable = true }
        finally { busy = false }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) scope.launch {
            busy = true
            error = null
            try {
                pairing = withContext(Dispatchers.IO) { repository.importFrom(context.contentResolver, uri) }
                unreadable = false
            } catch (e: PairingFormatException) { error = e.message }
            catch (_: PairingSaveException) { error = UiTexts.SAVE_ERROR }
            catch (_: GeneralSecurityException) { error = UiTexts.SAVE_ERROR }
            catch (_: SecurityException) { error = UiTexts.READ_ERROR }
            catch (_: IOException) { error = UiTexts.READ_ERROR }
            finally { busy = false }
        }
    }
    Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Column(Modifier.safeDrawingPadding().padding(24.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Text(UiTexts.TITLE, style = MaterialTheme.typography.headlineSmall)
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(UiTexts.PAIRING, style = MaterialTheme.typography.titleMedium)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(
                            if (unreadable) UiTexts.UNREADABLE else pairing?.let { UiTexts.IMPORTED + it.displayName } ?: UiTexts.EMPTY,
                            modifier = Modifier.weight(1f).padding(end = 8.dp),
                        )
                        Button(onClick = { picker.launch(arrayOf("*/*")) }, enabled = !busy) {
                            Text(if (pairing != null && !unreadable) UiTexts.REIMPORT else UiTexts.IMPORT)
                        }
                    }
                    pairing?.warning?.let { Text(it, color = MaterialTheme.colorScheme.tertiary) }
                }
            }
            Text(UiTexts.NOTE, color = MaterialTheme.colorScheme.outline, style = MaterialTheme.typography.bodySmall)
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        }
    }
}

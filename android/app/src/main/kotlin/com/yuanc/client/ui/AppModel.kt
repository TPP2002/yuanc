package com.yuanc.client.ui

import android.content.ContentResolver
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.yuanc.client.core.pairing.PairingFormatException
import com.yuanc.client.core.storage.StoredPairingUnreadableException
import com.yuanc.client.core.storage.PairingLockedException
import com.yuanc.client.core.ui.PairingStatus
import com.yuanc.client.pairing.PairingRepository
import com.yuanc.client.pairing.PairingSaveException
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.ProviderException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class AppModel(private val repository: PairingRepository) {
    var pairing: PairingStatus by mutableStateOf(PairingStatus.None)
        private set
    var loaded by mutableStateOf(false)
        private set
    var importing by mutableStateOf(false)
        private set
    var importError: String? by mutableStateOf(null)
        private set
    var clearError: String? by mutableStateOf(null)
        private set

    suspend fun load() {
        try {
            val file = withContext(Dispatchers.IO) { repository.load() }
            pairing = file?.let { PairingStatus.of(it) } ?: PairingStatus.None
        } catch (_: StoredPairingUnreadableException) {
            pairing = PairingStatus.Unreadable
        } finally {
            loaded = true
        }
    }
    suspend fun importFile(resolver: ContentResolver, uri: Uri) {
        importing = true
        importError = null
        try {
            val file = withContext(Dispatchers.IO) { repository.importFrom(resolver, uri) }
            pairing = PairingStatus.of(file)
        } catch (error: PairingLockedException) {
            importError = error.message
        } catch (error: PairingFormatException) {
            importError = error.message
        } catch (_: PairingSaveException) {
            importError = UiTexts.SAVE_ERROR
        } catch (_: GeneralSecurityException) {
            importError = UiTexts.SAVE_ERROR
        } catch (_: ProviderException) {
            importError = UiTexts.SAVE_ERROR
        } catch (_: SecurityException) {
            importError = UiTexts.READ_ERROR
        } catch (_: IOException) {
            importError = UiTexts.READ_ERROR
        } finally {
            importing = false
        }
    }
    suspend fun clear() {
        clearError = null
        try {
            withContext(Dispatchers.IO) { repository.clear() }
            pairing = PairingStatus.None
        } catch (error: PairingLockedException) {
            clearError = error.message
        } catch (_: IOException) {
            clearError = UiTexts.CLEAR_ERROR
        }
    }
}

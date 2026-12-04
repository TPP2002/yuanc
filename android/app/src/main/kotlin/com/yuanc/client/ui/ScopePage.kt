package com.yuanc.client.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight

@Composable
fun ScopePage() {
    YcList {
        Row(Modifier.fillMaxWidth().semantics {
            role = Role.RadioButton
            selected = true
        }.padding(vertical = Tokens.s3), horizontalArrangement = Arrangement.spacedBy(Tokens.s3)) {
            SelectedRadio()
            Column {
                Text(UiTexts.ALL_APPS, fontWeight = FontWeight.Bold)
                Text(UiTexts.ALL_APPS_DESCRIPTION, color = LocalPalette.current.text2, fontSize = Tokens.small, lineHeight = Tokens.smallLine)
            }
        }
    }
}

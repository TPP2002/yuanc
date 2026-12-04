package com.yuanc.client.core.ui

enum class Tone { N, Info, Warn, Ok, Bad }
enum class Glyph { Ring, Dots, Bars, Check, Spin, Ask, Bang, X, Plug }
enum class Flow { None, Forward, Reverse, Fast }
enum class TextTone { Plain, Muted, Warn, Bad }
data class TileSpec(val tone: Tone, val glyph: Glyph, val flow: Flow = Flow.None, val filled: Boolean = false)

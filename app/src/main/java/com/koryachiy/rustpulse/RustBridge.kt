package com.koryachiy.rustpulse

object RustBridge {
    init {
        System.loadLibrary("rust_pulse")
    }

    @JvmStatic
    external fun rustInfo(): String

    @JvmStatic
    external fun generatePassword(
        length: Int,
        upper: Boolean,
        lower: Boolean,
        digits: Boolean,
        symbols: Boolean
    ): String

    @JvmStatic
    external fun analyzePassword(password: String): String

    @JvmStatic
    external fun sha256Hex(input: String): String

    @JvmStatic
    external fun base64Encode(input: String): String

    @JvmStatic
    external fun base64Decode(input: String): String

    @JvmStatic
    external fun hexEncode(input: String): String

    @JvmStatic
    external fun textStats(input: String): String
}

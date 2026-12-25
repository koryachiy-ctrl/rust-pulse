package com.koryachiy.rustpulse

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.res.ColorStateList
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.SeekBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton

class MainActivity : AppCompatActivity() {

    private lateinit var tvPassword: TextView
    private lateinit var progressStrength: ProgressBar
    private lateinit var tvStrength: TextView
    private lateinit var tvLengthLabel: TextView
    private lateinit var seekLength: SeekBar
    private lateinit var cbUpper: CheckBox
    private lateinit var cbLower: CheckBox
    private lateinit var cbDigits: CheckBox
    private lateinit var cbSymbols: CheckBox

    private lateinit var etInput: EditText
    private lateinit var tvStats: TextView
    private lateinit var tvOutput: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val tvEngineInfo = findViewById<TextView>(R.id.tvEngineInfo)
        tvEngineInfo.text = RustBridge.rustInfo()

        tvPassword = findViewById(R.id.tvPassword)
        progressStrength = findViewById(R.id.progressStrength)
        tvStrength = findViewById(R.id.tvStrength)
        tvLengthLabel = findViewById(R.id.tvLengthLabel)
        seekLength = findViewById(R.id.seekLength)
        cbUpper = findViewById(R.id.cbUpper)
        cbLower = findViewById(R.id.cbLower)
        cbDigits = findViewById(R.id.cbDigits)
        cbSymbols = findViewById(R.id.cbSymbols)

        etInput = findViewById(R.id.etInput)
        tvStats = findViewById(R.id.tvStats)
        tvOutput = findViewById(R.id.tvOutput)

        seekLength.setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                tvLengthLabel.text = "Длина: ${progress + 6}"
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        })

        findViewById<MaterialButton>(R.id.btnGenerate).setOnClickListener {
            generateAndDisplay()
        }

        findViewById<MaterialButton>(R.id.btnCopyPass).setOnClickListener {
            copyToClipboard("Пароль", tvPassword.text.toString())
        }

        findViewById<MaterialButton>(R.id.btnSha256).setOnClickListener {
            tvOutput.text = RustBridge.sha256Hex(etInput.text.toString())
        }

        findViewById<MaterialButton>(R.id.btnB64Enc).setOnClickListener {
            tvOutput.text = RustBridge.base64Encode(etInput.text.toString())
        }

        findViewById<MaterialButton>(R.id.btnB64Dec).setOnClickListener {
            tvOutput.text = RustBridge.base64Decode(etInput.text.toString())
        }

        findViewById<MaterialButton>(R.id.btnHex).setOnClickListener {
            tvOutput.text = RustBridge.hexEncode(etInput.text.toString())
        }

        findViewById<MaterialButton>(R.id.btnCopyOut).setOnClickListener {
            copyToClipboard("Результат", tvOutput.text.toString())
        }

        etInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                updateStats(s?.toString() ?: "")
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        // Initial generation on start
        generateAndDisplay()
        updateStats("")
    }

    private fun generateAndDisplay() {
        val len = seekLength.progress + 6
        val pwd = RustBridge.generatePassword(
            len,
            cbUpper.isChecked,
            cbLower.isChecked,
            cbDigits.isChecked,
            cbSymbols.isChecked
        )
        tvPassword.text = pwd

        val parts = RustBridge.analyzePassword(pwd).split("|")
        if (parts.size >= 4) {
            val score = parts[0].toIntOrNull() ?: 0
            val entropy = parts[1]
            val label = parts[2]
            val crackTime = parts[3]

            progressStrength.progress = score
            val colorRes = when {
                score < 35 -> R.color.status_weak
                score < 60 -> R.color.status_medium
                score < 85 -> R.color.status_good
                else -> R.color.status_strong
            }
            progressStrength.progressTintList = ColorStateList.valueOf(
                ContextCompat.getColor(this, colorRes)
            )
            tvStrength.text = "$label • $entropy бит • Подбор: $crackTime"
        }
    }

    private fun updateStats(text: String) {
        val parts = RustBridge.textStats(text).split("|")
        if (parts.size >= 4) {
            tvStats.text = "Символов: ${parts[0]} • Слов: ${parts[1]} • Строк: ${parts[2]} • Байт: ${parts[3]}"
        }
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "Скопировано: $label", Toast.LENGTH_SHORT).show()
    }
}

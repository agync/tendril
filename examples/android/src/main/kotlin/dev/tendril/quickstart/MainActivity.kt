package dev.tendril.quickstart

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import dev.tendril.TendrilEndpoint
import java.io.File
import java.util.concurrent.Executors
import quickstart.Paired
import quickstart.pairByUri
import quickstart.talk

/** Scan or paste the host's URI, compare the check string, show the host's message. */
class MainActivity : Activity() {
  private lateinit var uri: EditText
  private lateinit var button: Button
  private lateinit var output: TextView

  // SDK calls block, so they run off the main thread.
  private val worker = Executors.newSingleThreadExecutor()
  private var client: TendrilEndpoint? = null
  private var paired: Paired? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    uri = EditText(this).apply { hint = "tendril://pair?..." }
    button = Button(this).apply { setOnClickListener { next() } }
    output = TextView(this).apply { textSize = 18f }
    val layout = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(48, 48, 48, 48)
      fitsSystemWindows = true
      addView(uri)
      addView(button)
      addView(output)
    }
    setContentView(layout)
    reset(intent)
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    reset(intent)
  }

  /** Fills in a scanned link. Pairing still waits for a tap. */
  private fun reset(intent: Intent) {
    intent.dataString?.let { uri.setText(it) }
    paired = null
    button.text = "Pair"
    output.text = ""
  }

  private fun next() {
    val scanned = uri.text.toString().trim()
    val pending = paired
    button.isEnabled = false
    worker.execute {
      try {
        val endpoint =
          client
            ?: TendrilEndpoint.create(stateDir().path, "phone").also { client = it }
        if (pending == null) {
          val result = pairByUri(endpoint, scanned)
          runOnUiThread {
            paired = result
            button.text = "The host confirmed and the strings match"
            output.text = "Check string: ${result.sas}\nCompare it with the host and answer y there."
          }
        } else {
          val reply = talk(endpoint, pending)
          runOnUiThread { output.text = "The host says: $reply" }
        }
      } catch (e: Exception) {
        runOnUiThread { output.text = "Failed: ${e.message}" }
      } finally {
        runOnUiThread { button.isEnabled = true }
      }
    }
  }

  // Never backed up: the Keystore key that seals the state stays on the device, so a restored
  // copy could not be opened.
  private fun stateDir() = File(noBackupFilesDir, "tendril")

  override fun onDestroy() {
    worker.execute { client?.close() }
    worker.shutdown()
    super.onDestroy()
  }
}

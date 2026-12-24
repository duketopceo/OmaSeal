import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Ui

// Store-new-secret form. Owns the three fields; reports intent upward via
// saveRequested/dismissRequested so no field id leaks outside this file.
Column {
  id: addForm

  property color fg
  property color accent

  // keyCatcher blocks shortcuts while any field holds focus — including
  // the provider popup, which owns keys while it's open.
  readonly property bool editing: serviceField.activeFocus || accountField.activeFocus || secretField.activeFocus || providerDropdown.popupOpen

  signal saveRequested(string service, string account, string secret, string provider)
  signal dismissRequested()

  function submit() {
    addForm.saveRequested(serviceField.text.trim(), accountField.text.trim(), secretField.text, providerDropdown.value)
  }

  function clear() {
    serviceField.text = ""
    accountField.text = ""
    secretField.text = ""
    providerDropdown.value = ""
  }

  function dismiss() {
    clear()
    dismissRequested()
  }

  spacing: Style.space(8)

  PanelSectionHeader {
    text: "STORE NEW SECRET"
    foreground: addForm.fg
  }

  TextField {
    id: serviceField
    width: parent.width
    placeholderText: "Service (e.g. openrouter, github)"
    foreground: addForm.fg
    Keys.onEscapePressed: addForm.dismiss()
  }

  TextField {
    id: accountField
    width: parent.width
    placeholderText: "Account (e.g. default, personal)"
    foreground: addForm.fg
    Keys.onEscapePressed: addForm.dismiss()
  }

  TextField {
    id: secretField
    width: parent.width
    password: true
    placeholderText: "Secret payload"
    foreground: addForm.fg
    Keys.onReturnPressed: addForm.submit()
    Keys.onEscapePressed: addForm.dismiss()
  }

  // Provider label — a fixed choice matching the engine's validator
  // registry plus blank-for-none. A non-empty selection saves as
  // `set --type api-key --provider <p>` in one invocation, so the key
  // joins bulk test enumeration immediately.
  SearchableDropdown {
    id: providerDropdown
    width: parent.width
    showLabel: false
    placeholderText: "Provider…"
    triggerLabel: "No provider"
    foreground: addForm.fg
    accent: addForm.accent
    options: [
      { value: "", label: "No provider", description: "Plain secret — not health-testable" },
      { value: "openrouter", label: "openrouter", description: "OpenRouter API key" },
      { value: "groq", label: "groq", description: "Groq API key" },
      { value: "github", label: "github", description: "GitHub token" },
      { value: "cloudflare", label: "cloudflare", description: "Cloudflare API token (Bearer auth)" },
      { value: "cloudflare-global", label: "cloudflare global key", description: "Cloudflare global key — sends account as X-Auth-Email" }
    ]
  }

  RowLayout {
    width: parent.width
    Item { Layout.fillWidth: true }
    Button {
      text: "Save Secret"
      bordered: true
      accent: addForm.accent
      onClicked: addForm.submit()
    }
  }

  PanelSeparator {
    foreground: addForm.fg
    width: parent.width
  }
}

import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Ui

// The secrets list surface: section header + scrollable rows + empty state.
// Reads model state through `store` (PanelModel) and reports every action
// upward through signals — delegates keep their `model.*` context props.
ColumnLayout {
  id: view

  property var store: null          // PanelModel
  property bool isAdding: false
  property bool testingAll: false   // a bulk test is in flight
  property color fg
  property color dim
  property color readableAccent
  property color urgent
  property string fontFamily

  signal copyRequested(string service, string account)
  signal deleteRequested(string service, string account)
  signal rowEntered(string service, string account)
  signal testRequested(string service, string account)
  signal testAllRequested()

  spacing: Style.space(10)

  // Section label + keybind hints on one row. The hints Text owns
  // the spare width and elides — a single long header string would
  // paint straight past the card's right border (PanelSectionHeader
  // is a bare Text: no width bound, no elide).
  RowLayout {
    Layout.fillWidth: true
    spacing: Style.space(8)

    PanelSectionHeader {
      text: "SECRETS (" + view.store.secretsModel.count + (view.store.hiddenCount > 0 ? "+" + view.store.hiddenCount : "") + ")"
      foreground: view.fg
    }

    Text {
      textFormat: Text.PlainText
      Layout.fillWidth: true
      horizontalAlignment: Text.AlignRight
      text: "j/k nav · / search · v vault · s sort · ⏎ copy · x del · t test · e " + (view.store.expanded ? "collapse" : "expand")
      color: view.dim
      font.family: view.fontFamily
      font.pixelSize: Style.font.caption
      elide: Text.ElideLeft
    }

    // Bulk health check — the engine walks every labeled api-key item.
    PanelActionButton {
      iconText: "󰙨"
      tooltipText: view.testingAll ? "Testing keys…" : "Test all labeled keys (t)"
      foreground: view.fg
      enabled: !view.testingAll
      onClicked: view.testAllRequested()
    }
  }

  // Scrollable secrets list — fillHeight absorbs whatever is left
  // of the card, so the list can never draw past the bottom border.
  Flickable {
    id: listFlickable
    Layout.fillWidth: true
    Layout.fillHeight: true
    Layout.minimumHeight: Style.space(60)
    implicitHeight: Math.min(secretsCol.implicitHeight,
      view.store.expanded ? Style.space(640)
        : (view.isAdding ? Style.space(220) : Style.space(420)))
    contentHeight: secretsCol.implicitHeight
    clip: true

    Column {
      id: secretsCol
      width: parent.width
      spacing: Style.space(6)

      // Empty State
      Text {
        textFormat: Text.PlainText
        visible: view.store.secretsModel.count === 0
        width: parent.width
        text: view.store.allSecrets.length > 0 ? "No matches." : "No secrets yet — press a or + Add to store one, or run: omaseal import 1password"
        wrapMode: Text.WordWrap
        color: view.dim
        font.family: view.fontFamily
        font.pixelSize: Style.font.bodySmall
        horizontalAlignment: Text.AlignHCenter
        topPadding: Style.space(12)
        bottomPadding: Style.space(12)
      }

      // Secrets Repeater
      Repeater {
        model: view.store.secretsModel
        delegate: BorderSurface {
          required property int index
          required property string service
          required property string account
          required property string label
          required property int hits
          required property string lastTs
          required property bool owned
          required property string provider
          required property string itemType
          required property string lastTestVerdict
          required property string lastTestAt
          required property string lastTestExpiresAt
          required property bool lastTestStale
          width: secretsCol.width
          implicitHeight: Style.space(42)
          radius: Style.cornerRadius
          color: index === view.store.selectedIndex ? Style.selectedFillFor(view.fg, view.readableAccent) : Style.controlFill(false, rowMouse.containsMouse, view.fg, view.readableAccent)
          borderSpec: Border.controlSpec(index === view.store.selectedIndex ? "selected" : (rowMouse.containsMouse ? "hover-cursor" : "normal"), view.fg, view.readableAccent)

          MouseArea {
            id: rowMouse
            anchors.fill: parent
            hoverEnabled: true
            onEntered: {
              view.rowEntered(service, account)
              view.store.selectedIndex = index
            }
            onClicked: view.copyRequested(service, account)
          }

          RowLayout {
            anchors.fill: parent
            anchors.leftMargin: Style.space(10)
            anchors.rightMargin: Style.space(8)
            spacing: Style.space(8)

            Text {
              text: "󰌋"
              color: index === view.store.selectedIndex ? view.readableAccent : view.dim
              font.pixelSize: Style.font.bodySmall
            }

            Column {
              Layout.fillWidth: true
              spacing: Style.space(2)

              Text {
                textFormat: Text.PlainText
                width: parent.width
                text: service + " / " + account
                color: view.fg
                font.family: view.fontFamily
                font.pixelSize: Style.font.bodySmall
                font.bold: true
                elide: Text.ElideRight
              }

              Text {
                textFormat: Text.PlainText
                width: parent.width
                text: {
                  var parts = []
                  if (!owned) parts.push("external")
                  if (label) parts.push(label)
                  // Label + verdict badges mirror `omaseal ls`'s
                  // itemLabelText: [api-key:provider] and a text verdict
                  // with a relative timestamp. Text only, no emoji.
                  if (itemType !== "" || provider !== "") {
                    var badge = ""
                    if (itemType !== "" && provider !== "") badge = itemType + ":" + provider
                    else if (itemType !== "") badge = itemType
                    else badge = "key:" + provider
                    parts.push("[" + badge + "]")
                  }
                  if (lastTs) parts.push("used " + view.store.ago(lastTs))
                  if (lastTestVerdict !== "") {
                    var v = lastTestVerdict === "valid" ? "valid" : (lastTestVerdict === "invalid" ? "invalid" : "unreachable")
                    parts.push("[" + v + (lastTestAt !== "" ? " " + view.store.ago(lastTestAt) : "") + "]")
                    if (lastTestStale) parts.push("[STALE]")
                  }
                  return parts.join(" · ")
                }
                color: view.dim
                font.family: view.fontFamily
                font.pixelSize: Style.font.caption
                elide: Text.ElideRight
                visible: text !== ""
              }
            }

            // Usage tally — how often this secret has been read.
            Text {
              textFormat: Text.PlainText
              visible: hits > 0
              text: "×" + hits
              color: view.readableAccent
              font.family: view.fontFamily
              font.pixelSize: Style.font.caption
              font.bold: true
            }

            Row {
              spacing: Style.space(4)

              PanelActionButton {
                iconText: "󰆏"
                tooltipText: "Copy to clipboard (sensitive)"
                foreground: view.fg
                onClicked: view.copyRequested(service, account)
              }

              // Only labeled items can be tested — an unlabeled row gets
              // no Test affordance.
              PanelActionButton {
                visible: provider !== ""
                iconText: "󰙨"
                tooltipText: "Test key at " + provider
                foreground: view.fg
                onClicked: view.testRequested(service, account)
              }

              PanelActionButton {
                iconText: "󰆴"
                tooltipText: "Delete secret"
                hoverColor: view.urgent
                foreground: view.fg
                onClicked: view.deleteRequested(service, account)
              }
            }
          }
        }
      }

      // Truncation footer — click or press e to expand.
      BorderSurface {
        visible: view.store.hiddenCount > 0
        width: secretsCol.width
        implicitHeight: Style.space(30)
        radius: Style.cornerRadius
        color: Style.controlFill(false, moreMouse.containsMouse, view.fg, view.readableAccent)
        borderSpec: Border.controlSpec(moreMouse.containsMouse ? "hover-cursor" : "normal", view.fg, view.readableAccent)

        MouseArea {
          id: moreMouse
          anchors.fill: parent
          hoverEnabled: true
          onClicked: view.store.expanded = true
        }

        Text {
          textFormat: Text.PlainText
          anchors.centerIn: parent
          text: "… " + view.store.hiddenCount + " more — expand for full list"
          color: view.dim
          font.family: view.fontFamily
          font.pixelSize: Style.font.caption
        }
      }
    }
  }
}

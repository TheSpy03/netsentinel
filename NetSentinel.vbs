' ============================================================
'  NetSentinel - silent launcher
'  Double-click this file to start in the background.
'  guard.py keeps it alive and restarts it if it crashes.
'  No console window, no tray popup, no message box.
' ============================================================
Option Explicit
Dim fso, sh, base, exe, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")

base = fso.GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = base

exe = "pythonw.exe"
If fso.FileExists(base & "\pythonw.exe") Then exe = base & "\pythonw.exe"

cmd = """" & exe & """ """ & base & "\guard.py"""

On Error Resume Next
sh.Run cmd, 0, False
If Err.Number <> 0 Then
    MsgBox "Python was not found." & vbCrLf & vbCrLf & _
           "Windows 7 supports Python 3.8.10 only." & vbCrLf & _
           "Install it and tick ""Add Python 3.8 to PATH"".", _
           vbCritical, "NetSentinel"
End If

Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
d = fso.GetParentFolderName(WScript.ScriptFullName)
Set lnk = sh.CreateShortcut(sh.SpecialFolders("Desktop") & "\TelcoShield.lnk")
lnk.TargetPath = sh.ExpandEnvironmentStrings("%SystemRoot%\System32\wscript.exe")
lnk.Arguments = """" & WScript.ScriptFullName & """"
lnk.IconLocation = d & "\telcoshield.ico"
lnk.WorkingDirectory = d
lnk.Save
sh.CurrentDirectory = d
On Error Resume Next
sh.Run "pyw -3 backend\app.py", 0, False
If Err.Number <> 0 Then
  Err.Clear
  sh.Run "pythonw backend\app.py", 0, False
End If
If Err.Number <> 0 Then MsgBox "Python 3 introuvable. Installez-le depuis python.org puis relancez.", 48, "TelcoShield"

Option Explicit

Dim Shell, Fso, Launcher, Command, ExitCode

Set Shell = CreateObject("WScript.Shell")
Set Fso = CreateObject("Scripting.FileSystemObject")

Launcher = Fso.BuildPath( _
    Fso.GetParentFolderName(WScript.ScriptFullName), _
    "Invoke-GreenboneRecurringWorkflow.ps1" _
)

If Not Fso.FileExists(Launcher) Then
    WScript.Quit 1
End If

Command = "powershell.exe -NoProfile -NonInteractive " & _
          "-WindowStyle Hidden -ExecutionPolicy RemoteSigned " & _
          "-File " & Chr(34) & Launcher & Chr(34)

If WScript.Arguments.Count > 1 Then
    WScript.Quit 1
End If

If WScript.Arguments.Count = 1 Then

    If WScript.Arguments(0) <> "ValidateOnly" Then
        WScript.Quit 1
    End If

    Command = Command & " -ValidateOnly"

End If

ExitCode = Shell.Run(Command, 0, True)

WScript.Quit ExitCode

Option Explicit

Dim Shell, Command, ExitCode

Set Shell = CreateObject("WScript.Shell")

Command = """" & Shell.ExpandEnvironmentStrings("%SystemRoot%") & _
    "\System32\WindowsPowerShell\v1.0\powershell.exe"" " & _
    "-NoProfile -NonInteractive -WindowStyle Hidden " & _
    "-ExecutionPolicy Bypass " & _
    "-File ""C:\greenbone-openvas\automation\Invoke-GreenboneReportRefresh.ps1"""

ExitCode = Shell.Run(Command, 0, True)

WScript.Quit ExitCode

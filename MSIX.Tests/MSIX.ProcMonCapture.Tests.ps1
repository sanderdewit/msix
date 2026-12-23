BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# Invoke-MsixProcMonCapture starts the app, and its log can be read
# -----------------------------------------------------------------------------
# It ran cmd.exe inside the package instead, so a capture nobody attended held
# none of the app's failures. Get-MsixProcMonFailure then failed on every
# capture: Process Monitor exports nothing when /Terminate is on the same
# command line (seen in Windows Sandbox).
# =============================================================================

Describe 'Invoke-MsixProcMonCapture' -Tag 'Trace' {

    BeforeEach {
        $script:Pml = Join-Path $TestDrive 'capture.pml'
        Set-Content -LiteralPath $script:Pml -Value 'x'
        Mock -ModuleName MSIX Resolve-MsixProcMonPath { 'C:\tools\Procmon.exe' }
        Mock -ModuleName MSIX Start-Sleep { }
        Mock -ModuleName MSIX Invoke-CommandInDesktopPackage { }
        Mock -ModuleName MSIX Start-Process { }
    }

    It 'starts the application by its AppUserModelID when Process Monitor is ready, and then stops it' {
        $started = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName MSIX Start-Process { $started.Add("$FilePath $ArgumentList") }
        Invoke-MsixProcMonCapture -PackageFamilyName 'Contoso.App_8wekyb3d8bbwe' -AppId 'App' -OutputPml $script:Pml -DurationSeconds 1 6>$null |
            Should -Be $script:Pml
        $started.Count | Should -Be 4
        $started[0]    | Should -BeLike 'C:\tools\Procmon.exe */BackingFile*'
        $started[1]    | Should -BeLike 'C:\tools\Procmon.exe */WaitForIdle*'
        $started[2]    | Should -BeLike 'shell:AppsFolder\Contoso.App_8wekyb3d8bbwe!App*'
        $started[3]    | Should -BeLike 'C:\tools\Procmon.exe */Terminate*'
    }

    It 'says so when the app cannot be started, and still stops Process Monitor' {
        Mock -ModuleName MSIX Start-Process -ParameterFilter { $FilePath -like 'shell:*' } { throw 'The system cannot find the file specified.' }
        { Invoke-MsixProcMonCapture -PackageFamilyName 'Contoso.App_8wekyb3d8bbwe' -AppId 'App' -OutputPml $script:Pml -DurationSeconds 1 6>$null } |
            Should -Throw "*Cannot start 'Contoso.App_8wekyb3d8bbwe!App'*installed*"
        Should -Invoke -ModuleName MSIX Start-Process -Times 1 -Exactly -ParameterFilter { "$ArgumentList" -match '/Terminate' }
    }
}

Describe 'Get-MsixProcMonFailure' -Tag 'Trace' {

    It 'lets Process Monitor finish its export, and returns the rows that failed' {
        $pml = Join-Path $TestDrive 'export.pml'
        Set-Content -LiteralPath $pml -Value 'x'
        Mock -ModuleName MSIX Resolve-MsixProcMonPath { 'C:\tools\Procmon.exe' }
        Mock -ModuleName MSIX Invoke-MsixProcess {
            if ($ArgumentList -contains '/Terminate') { return }      # what Process Monitor does
            Set-Content -LiteralPath $ArgumentList[[array]::IndexOf($ArgumentList, '/SaveAs') + 1] -Value @(
                '"Process Name","PID","Operation","Path","Result"'
                '"app.exe","10","CreateFile","C:\App\a.log","ACCESS DENIED"'
                '"app.exe","10","CreateFile","C:\App\a.txt","SUCCESS"'
                '"other.exe","11","CreateFile","C:\App\b.log","ACCESS DENIED"'
                '"system","4","CreateFile","C:\App\c.log","ACCESS DENIED"')
        }
        @(Get-MsixProcMonFailure -PmlPath $pml 6>$null).Path                                 | Should -Be 'C:\App\a.log', 'C:\App\b.log', 'C:\App\c.log'
        @(Get-MsixProcMonFailure -PmlPath $pml -ProcessName app 6>$null).Path                | Should -Be 'C:\App\a.log'
        @(Get-MsixProcMonFailure -PmlPath $pml -ProcessName app.exe, other.exe 6>$null).Path | Should -Be 'C:\App\a.log', 'C:\App\b.log'
    }
}

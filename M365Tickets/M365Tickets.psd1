@{
    RootModule        = 'M365Tickets.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '5d1b9f0e-3c7a-4b57-9a42-6f0f3e8c2d11'
    Author            = 'Malik Nakoa'
    Description       = 'Why someone cannot sign in to Microsoft 365, and whether someone else has.'
    PowerShellVersion = '5.1'
    FunctionsToExport = 'Get-SignInProblem', 'Get-TakeoverSign'
    CmdletsToExport   = @()
    AliasesToExport   = @()
}

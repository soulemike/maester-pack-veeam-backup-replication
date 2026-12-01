function Get-VbrInventory {
    [CmdletBinding()]
    param([string[]]$JobId)
    # This is a bounded read-only callback, not a general module executor.
    $state=Get-MtConnectionState -Service VBR.RestApi
    if(-not $state -or $state.Inventory -isnot [scriptblock]){throw 'VBR.NotConnected'}
    & $state.Inventory @PSBoundParameters
}

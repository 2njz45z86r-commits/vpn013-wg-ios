# Windows Installer's File.Language column allows up to 20 characters. The
# full list of PE translations can be longer for the multilingual client.
function Get-MsiFileLanguage([string]$ResourceLanguages) {
    if ($ResourceLanguages.Length -le 20) { return $ResourceLanguages }
    $values = @($ResourceLanguages.Split(','))
    if (@($values | Where-Object { $_ -notmatch '^[0-9]{1,5}$' }).Count) {
        throw 'Invalid PE resource language list'
    }
    # Prefer the language of this MSI (1033) when it is present in the file.
    if ($values -contains '1033') { return '1033' }
    return $values[0]
}

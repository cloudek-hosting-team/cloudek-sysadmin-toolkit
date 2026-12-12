@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        'PSAvoidUsingWriteHost',            # these are interactive admin scripts
        'PSMissingModuleManifestField'      # requirements.psd1 is a Functions file, not a module manifest
    )
}

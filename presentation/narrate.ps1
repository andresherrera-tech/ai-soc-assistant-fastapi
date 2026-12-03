param(
  [Parameter(Mandatory = $true)][string]$TextPath,
  [Parameter(Mandatory = $true)][string]$OutPath
)

Add-Type -AssemblyName System.Speech

$text = Get-Content -Raw -Encoding UTF8 $TextPath
$synthesizer = New-Object System.Speech.Synthesis.SpeechSynthesizer

$spanishVoice = $synthesizer.GetInstalledVoices() |
  Where-Object { $_.VoiceInfo.Culture.Name -like 'es-*' } |
  Select-Object -First 1
if ($spanishVoice) {
  $synthesizer.SelectVoice($spanishVoice.VoiceInfo.Name)
}

$synthesizer.Rate = -1
$synthesizer.Volume = 100
$synthesizer.SetOutputToWaveFile($OutPath)
$synthesizer.Speak($text)
$synthesizer.Dispose()

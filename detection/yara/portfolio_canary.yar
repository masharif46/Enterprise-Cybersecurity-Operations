rule Portfolio_Harmless_Canary {
  meta:
    description = "Detects a harmless portfolio demonstration marker, not malware"
  strings:
    $marker = "SOC-LAB-CANARY-v1" ascii
  condition:
    $marker
}

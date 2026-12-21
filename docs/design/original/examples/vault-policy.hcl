# Example for target B. Use only the decrypt stanza for source A after cutover.
path "transit/encrypt/profile-key" {
  capabilities = ["update"]
}
path "transit/decrypt/profile-key" {
  capabilities = ["update"]
}

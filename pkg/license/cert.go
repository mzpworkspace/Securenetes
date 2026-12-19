package license

// CertPrefix marks a signed Mirror Proof Certificate. The prefix is part of what is signed, so a certificate can
// never be passed off as a licence (SN1) or the other way round.
const CertPrefix = "SNC1"

// CertProof is one attack -> heal -> re-attack -> health result from the mirror.
type CertProof struct {
	Target       string `json:"target"`
	Hole         string `json:"hole"`
	Heal         string `json:"heal"`
	AttackBefore string `json:"attack_before"`
	AttackAfter  string `json:"attack_after"`
	HealthAfter  string `json:"health_after"`
}

// CertClaim is what a licensed binary reports after a passed mirror run: the contract between
// `securenetes certify` and any certificate server.
type CertClaim struct {
	Version   string      `json:"version"`
	Resources int         `json:"resources"`
	Findings  int         `json:"findings"`
	Healed    int         `json:"healed"`
	Proofs    []CertProof `json:"proofs"`
	Twin      string      `json:"twin"`     // what the API-server twin said about the healed manifests
	Defences  int         `json:"defences"` // runtime defences accepted by the real schemas
	Evidence  string      `json:"evidence"` // sha256 of the healed manifests + findings (hex)
}

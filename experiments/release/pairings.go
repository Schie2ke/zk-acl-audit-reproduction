package main

// Streaming version of experiments/histories/srs/verify for the baseline and five evidence archives.
import (
	"encoding/json"

	bn "github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fp"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"io"
	"math/big"
	"os"
)

type P1 [3]string
type P2 [3][2]string
type VK struct {
	A  P1 `json:"vk_alpha_1"`
	B  P2 `json:"vk_beta_2"`
	G  P2 `json:"vk_gamma_2"`
	D  P2 `json:"vk_delta_2"`
	IC []P1
}
type Evidence struct {
	Proof struct {
		A P1 `json:"pi_a"`
		B P2 `json:"pi_b"`
		C P1 `json:"pi_c"`
	}
	PublicSignals []string
}

func valid(t bool) {
	if !t {
		panic("verification failed")
	}
}
func value(x string, p *big.Int) *big.Int {
	v, ok := new(big.Int).SetString(x, 10)
	valid(ok && v.Sign() >= 0 && v.Cmp(p) < 0)
	return v
}
func g1(a P1) (p bn.G1Affine) {
	valid(a[2] == "1")
	p.X.SetBigInt(value(a[0], fp.Modulus()))
	p.Y.SetBigInt(value(a[1], fp.Modulus()))
	valid(p.IsOnCurve() && p.IsInSubGroup() && !p.IsInfinity())
	return
}
func g2(a P2) (q bn.G2Affine) {
	valid(a[2] == [2]string{"1", "0"})
	q.X.A0.SetBigInt(value(a[0][0], fp.Modulus()))
	q.X.A1.SetBigInt(value(a[0][1], fp.Modulus()))
	q.Y.A0.SetBigInt(value(a[1][0], fp.Modulus()))
	q.Y.A1.SetBigInt(value(a[1][1], fp.Modulus()))
	valid(q.IsOnCurve() && q.IsInSubGroup() && !q.IsInfinity())
	return
}

// Only a verification-key coefficient may be the canonical neutral element.
// Keep the stricter non-infinity checks on proof points and on alpha, beta, gamma, delta.
func coefficient(a P1) (p bn.G1Affine) {
	if a == (P1{"0", "1", "0"}) {
		return p
	}
	return g1(a)
}
func verify(v VK, e Evidence) bool {
	valid(len(v.IC) == len(e.PublicSignals)+1)
	x := coefficient(v.IC[0])
	for i, s := range e.PublicSignals {
		c := coefficient(v.IC[i+1])
		c.ScalarMultiplication(&c, value(s, fr.Modulus()))
		x.Add(&x, &c)
	}
	a := g1(e.Proof.A)
	a.Neg(&a)
	ok, err := bn.PairingCheck([]bn.G1Affine{a, g1(v.A), x, g1(e.Proof.C)}, []bn.G2Affine{g2(e.Proof.B), g2(v.B), g2(v.G), g2(v.D)})
	valid(err == nil)
	return ok
}

func main() {
	dec := json.NewDecoder(os.Stdin)
	total, failures := 0, 0
	exceptional := make(map[string]int)
	for {
		var item struct {
			Name   string
			Group  string
			VK     VK
			Record Evidence
		}
		if err := dec.Decode(&item); err == io.EOF {
			break
		} else if err != nil {
			panic(err)
		}
		e := item.Record
		if len(e.PublicSignals) == 0 || !verify(item.VK, e) {
			panic("invalid original proof: " + item.Name)
		}
		if e.PublicSignals[0] == "0" {
			e.PublicSignals[0] = "1"
		} else {
			e.PublicSignals[0] = "0"
		}
		if verify(item.VK, e) {
			failures++
			valid(item.Group != "")
			exceptional[item.Group]++
		}
		total++
	}
	valid(total == 18326)
	valid(json.NewEncoder(os.Stdout).Encode(struct {
		Total      int
		Failures   int
		Exceptions map[string]int
	}{total, failures, exceptional}) == nil)
}

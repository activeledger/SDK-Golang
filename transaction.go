package activeledger

import (
	"encoding/base64"
	"fmt"
	"time"
)

// Transaction is a signed transaction, ready to submit.
//
// Body is the $tx object. Sigs maps a signer label to a base64 signature over
// the canonical bytes of Body and NOTHING ELSE -- not the envelope, not a
// hash of it, not a length-prefixed form.
type Transaction struct {
	Body     *Object
	Sigs     map[string]string
	SelfSign bool
	// Territoriality, when set, is sent as $territoriality on the envelope:
	// the node that writes first. It is outside $tx, so it is not signed.
	Territoriality string

	sigOrder []string
}

// Envelope returns the full submittable document.
func (t *Transaction) Envelope() *Object {
	out := NewObject().Set("$tx", t.Body)
	if t.SelfSign {
		out.Set("$selfsign", true)
	}
	if t.Territoriality != "" {
		out.Set("$territoriality", t.Territoriality)
	}
	sigs := NewObject()
	for _, label := range t.sigOrder {
		sigs.Set(label, t.Sigs[label])
	}
	return out.Set("$sigs", sigs)
}

// JSON renders the envelope for submission.
func (t *Transaction) JSON() (string, error) { return CanonicalJSON(t.Envelope()) }

// SignedBytes returns the exact bytes that were signed. The fastest way to
// diagnose a 1220.
func (t *Transaction) SignedBytes() ([]byte, error) { return CanonicalBytes(t.Body) }

// OnboardTransaction builds the onboarding transaction for a new identity.
//
// Two things here are the most common first failure in any port, so they
// happen in one place rather than being left to a caller:
//
//   - $selfsign is true and $sigs is keyed by the $i LABEL ("identity"), not
//     by a stream id. There is no stream yet.
//   - type is always present. The ledger defaults a missing type to "rsa" and
//     then attempts RSA verification against a base64 post-quantum blob,
//     returning 1220 with nothing said about key types.
func OnboardTransaction(signer Signer, label string) (*Transaction, error) {
	if label == "" {
		label = "identity"
	}
	body := NewObject().
		Set("$namespace", "default").
		Set("$contract", "onboard").
		Set("$i", NewObject().Set(label, NewObject().
			Set("type", string(signer.KeyType())).
			Set("publicKey", signer.PublicKey()))).
		Set("$o", NewObject())

	message, err := CanonicalBytes(body)
	if err != nil {
		return nil, err
	}
	signature, err := signer.Sign(message)
	if err != nil {
		return nil, fmt.Errorf("signing onboard transaction: %w", err)
	}
	return &Transaction{
		Body:     body,
		Sigs:     map[string]string{label: base64.StdEncoding.EncodeToString(signature)},
		SelfSign: true,
		sigOrder: []string{label},
	}, nil
}

// Builder builds an ordinary transaction.
//
// The signature covers JSON.stringify($tx), so keys are written in
// JavaScript's order: array-index keys first, then insertion order. See
// CanonicalJSON.
type Builder struct {
	namespace      string
	contract       string
	entry          string
	inputs         *Object
	outputs        *Object
	readonly       *Object
	signers        map[string]Signer
	signOrder      []string
	expire         string
	leader         bool
	territoriality string
}

// NewBuilder starts a transaction.
func NewBuilder() *Builder {
	return &Builder{
		inputs:   NewObject(),
		outputs:  NewObject(),
		readonly: NewObject(),
		signers:  map[string]Signer{},
	}
}

func (b *Builder) Namespace(v string) *Builder { b.namespace = v; return b }
func (b *Builder) Contract(v string) *Builder  { b.contract = v; return b }
func (b *Builder) Entry(v string) *Builder     { b.entry = v; return b }

// Input adds an input stream, its signing key and any payload fields.
func (b *Builder) Input(streamID string, signer Signer, payload *Object) *Builder {
	if payload == nil {
		payload = NewObject()
	}
	b.inputs.Set(streamID, payload)
	if _, seen := b.signers[streamID]; !seen {
		b.signOrder = append(b.signOrder, streamID)
	}
	b.signers[streamID] = signer
	return b
}

// Output adds an output stream and its payload.
func (b *Builder) Output(streamID string, payload *Object) *Builder {
	if payload == nil {
		payload = NewObject()
	}
	b.outputs.Set(streamID, payload)
	return b
}

// ReadOnly adds a stream to $r.
//
// The contract receives the named streams and can hand values back with
// returnToRemote, which arrive in Response.Responses. To read a stream
// without a transaction, a node also serves POST /a/stream (documents by id)
// and GET /a/status.
func (b *Builder) ReadOnly(label, streamID string) *Builder {
	b.readonly.Set(label, streamID)
	return b
}

// Expire sets $tx.$expire: nodes refuse the transaction after t.
//
// Set it on anything you might retry. With $expire set, sending the same
// signed transaction again is refused with "Transaction Exists" instead of
// running it twice. t is written as an ISO 8601 UTC string with
// milliseconds, as JavaScript's toISOString writes it. The zero time clears
// it.
func (b *Builder) Expire(t time.Time) *Builder {
	if t.IsZero() {
		b.expire = ""
	} else {
		b.expire = t.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	return b
}

// Leader sets $tx.$leader to ask for leader mode. It is part of what is
// signed.
func (b *Builder) Leader(v bool) *Builder { b.leader = v; return b }

// Territoriality sets $territoriality on the envelope: the node that writes
// first. It is outside $tx, so it is not signed. The node refuses a transaction
// that has both this and $tx.$leader, so Build returns an error for the pair.
func (b *Builder) Territoriality(node string) *Builder { b.territoriality = node; return b }

// Build signs and returns the transaction.
func (b *Builder) Build() (*Transaction, error) {
	if b.namespace == "" {
		return nil, fmt.Errorf("namespace is required")
	}
	if b.contract == "" {
		return nil, fmt.Errorf("contract is required")
	}
	if len(b.signers) == 0 {
		return nil, fmt.Errorf("at least one input with a signing key is required")
	}
	for _, section := range []struct {
		name    string
		streams *Object
	}{{"$i", b.inputs}, {"$o", b.outputs}} {
		for _, label := range section.streams.keys {
			payload, _ := section.streams.values[label].(*Object)
			if stream, ok := payload.values["$stream"]; ok {
				if _, ok := stream.(string); !ok {
					return nil, fmt.Errorf("$stream in %s[%q] must be a string", section.name, label)
				}
			}
		}
	}

	body := NewObject()
	if b.entry != "" {
		body.Set("$entry", b.entry)
	}
	body.Set("$namespace", b.namespace).Set("$contract", b.contract).Set("$i", b.inputs)
	if b.outputs.Len() > 0 {
		body.Set("$o", b.outputs)
	}
	if b.readonly.Len() > 0 {
		body.Set("$r", b.readonly)
	}
	if b.expire != "" {
		body.Set("$expire", b.expire)
	}
	if b.leader {
		body.Set("$leader", true)
	}
	if b.leader && b.territoriality != "" {
		return nil, fmt.Errorf("$tx.$leader cannot be combined with $territoriality: the node refuses the pair")
	}

	message, err := CanonicalBytes(body)
	if err != nil {
		return nil, err
	}
	sigs := map[string]string{}
	for _, label := range b.signOrder {
		signature, err := b.signers[label].Sign(message)
		if err != nil {
			return nil, fmt.Errorf("signing for %s: %w", label, err)
		}
		sigs[label] = base64.StdEncoding.EncodeToString(signature)
	}
	return &Transaction{Body: body, Sigs: sigs, Territoriality: b.territoriality, sigOrder: b.signOrder}, nil
}

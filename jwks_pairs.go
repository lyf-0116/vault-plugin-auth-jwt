// Copyright IBM Corp. 2018, 2025
// SPDX-License-Identifier: MPL-2.0

package jwtauth

import (
	"fmt"

	"github.com/mitchellh/mapstructure"
)

type JWKSPair struct {
	JWKSUrl   string `mapstructure:"jwks_url"`
	JWKSCAPEM string `mapstructure:"jwks_ca_pem"`
	Issuer    string `mapstructure:"issuer"`
}

func NewJWKSPairsConfig(jc *jwtConfig) ([]*JWKSPair, error) {
	if len(jc.JWKSPairs) <= 0 {
		return nil, nil
	}

	pairs := make([]*JWKSPair, 0, len(jc.JWKSPairs))
	for i := 0; i < len(jc.JWKSPairs); i++ {
		pairsMap, ok := jc.JWKSPairs[i].(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("jwks_pairs must be provided as a list of json objects with the fields jwks_url, jwks_ca_pem, and optional issuer")
		}
		jp, err := Initialize(pairsMap)
		if err != nil {
			return nil, err
		}
		// A mount-level bound_issuer applies to all pairs, so it is also the
		// effective issuer for pairs that don't declare one explicitly.
		if jp.Issuer == "" {
			jp.Issuer = jc.BoundIssuer
		}
		pairs = append(pairs, jp)
	}

	return pairs, nil
}

func Initialize(jp map[string]interface{}) (*JWKSPair, error) {
	var newJp JWKSPair
	if err := mapstructure.Decode(jp, &newJp); err != nil {
		return nil, err
	}

	return &newJp, nil
}

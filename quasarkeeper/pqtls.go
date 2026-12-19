// Copyright 2025-2026 Hanzo AI Inc. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package quasarkeeper

import "hanzo.ai/ha/quasar"

// PurePQClusterPKI aliases quasar.PurePQClusterPKI so all Quasar protocol
// frontends share one FIPS 204 ML-DSA-65 CA and Pure-PQ mTLS 1.3 PKI builder.
type PurePQClusterPKI = quasar.PurePQClusterPKI

// GeneratePurePQClusterPKI generates a FIPS 204 ML-DSA-65 CA and ML-DSA-65
// workload leaf certificates for nodeIDs via the unified engine package.
func GeneratePurePQClusterPKI(nodeIDs []string, dnsSuffix string) (*PurePQClusterPKI, error) {
	return quasar.GeneratePurePQClusterPKI(nodeIDs, dnsSuffix)
}

import { bindings, defineConfig } from "cf/config";

// Cofferdam Self attester Worker — Cloudflare config.
//
// Holds the SelfAttester ECDSA private key as a Cloudflare-managed secret and
// signs bind messages for `NullifierRegistry` on Base, after re-verifying the
// proof's Celo-anchored facts against Self's registry (decision 0004).
// Strictly service-binding only — `workersDev: false`, `previewUrls: false`
// and zero routes/domains. The only caller is `cofferdam-api` via its service
// binding. No accountId, no secrets in this file (set secrets via
// `npx wrangler secret put <NAME> --name cofferdam-attester`).
export default defineConfig({
	worker: {
		name: "cofferdam-attester",
		compatibilityDate: "2026-05-30",
		compatibilityFlags: [
			"nodejs_compat",
		],
		entrypoint: "src/index.ts",
		// Private Worker: service-binding only.
		workersDev: false,
		previewUrls: false,
		// Observability — tail-able logs are the audit trail for every sign and
		// every gate rejection. Free tier, 7-day retention; Logpush in production.
		observability: {
			enabled: true,
		},
		env: {
			// Deployed value; local `cf dev` overrides it to "development" via .dev.vars.
			ENVIRONMENT: bindings.text("staging"),
			// Base Sepolia chain id, part of the signed preimage.
			BASE_CHAIN_ID: bindings.text("84532"),
			// Sole NullifierRegistry the attester signs for. MUST stay identical to
			// `SEPOLIA_DEPLOYMENTS.NullifierRegistry` in cofferdam-api/src/chain/deployments.ts.
			NULLIFIER_REGISTRY_ADDRESS: bindings.text("0xF025204964A355D3125CF15Bd606B8CFc92FbDB6"),
			// Ceremony co-sign (decisions 0016 and 0090 item 5).
			CEREMONY_SIGNATURE: bindings.text("eip712"),
			CEREMONY_REGISTRY_ADDRESS: bindings.text("0x44A2B59d5D39f773C2e65469e0Dd3217E53823Af"),
			CEREMONY_SIGNER: bindings.text("key"),
			// Celo bind gate pins (Self.xyz on Celo mainnet).
			CELO_RPC_URL: bindings.text("https://forno.celo.org"),
			SELF_CELO_CHAIN_ID: bindings.text("42220"),
			SELF_HUB_ADDRESS: bindings.text("0xe57F4773bd9c9d8b6Cd70431117d353298B9f5BF"),
			SELF_PASSPORT_REGISTRY_ADDRESS: bindings.text("0x37F5CB8cB1f6B00aa768D8aA99F1A9289802A968"),
		},
	},
});

// Copyright (c) 2026 Cofferdam Inc
// SPDX-License-Identifier: Apache-2.0
import { WorkerEntrypoint } from 'cloudflare:workers';
import { createPublicClient, http, parseAbi, size, type Address, type Hex } from 'viem';
import { baseSepolia } from 'viem/chains';
import { matchesPixel } from './policy';

const abi = parseAbi(['function isValidSignature(address,bytes32,bytes,bytes) view returns (bool)']);

export default class PixelAttester extends WorkerEntrypoint {
  health(): string { return "pixel-84532-v1"; }
  async verifyGenesis(sender: Address, hash: Hex, config: Hex, assertion: Hex): Promise<boolean> {
    if (!matchesPixel(assertion) || size(config) !== 64 || size(hash) !== 32) return false;
    const client = createPublicClient({ chain: baseSepolia, transport: http('https://sepolia.base.org') });
    if (await client.getChainId() !== 84532) return false;
    return client.readContract({
      address: '0x574A8e6f46a836b7A547575C9D605A42F7D6419c',
      abi, functionName: 'isValidSignature', args: [sender, hash, config, assertion],
    });
  }

  override async fetch(): Promise<Response> { return new Response(null, { status: 404 }); }
}

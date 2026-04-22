import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { PublicKey, Keypair, LAMPORTS_PER_SOL } from "@solana/web3.js";
import { Tercio } from "../target/types/tercio";
import { randomBytes } from "crypto";
import {
  awaitComputationFinalization,
  getArciumEnv,
  getCompDefAccOffset,
  getArciumAccountBaseSeed,
  getArciumProgramId,
  getArciumProgram,
  uploadCircuit,
  RescueCipher,
  deserializeLE,
  getMXEPublicKey,
  getMXEAccAddress,
  getMempoolAccAddress,
  getCompDefAccAddress,
  getExecutingPoolAccAddress,
  getComputationAccAddress,
  getClusterAccAddress,
  getLookupTableAddress,
  x25519,
} from "@arcium-hq/client";
import * as fs from "fs";
import * as path from "path";
import { expect } from "chai";

const GAME_SEED = Buffer.from("tercio_game");
const PLAYER_SEED = Buffer.from("tercio_player");
const PLATFORM_FEE_BPS = 500n;
const PLATFORM_TREASURY = new PublicKey(
  "4LJq2WUxc78SCRiFq811hmcnmye9Wcbf6PhwcLSoGeoV",
);

describe("Tercio", () => {
  anchor.setProvider(anchor.AnchorProvider.env());
  const program = anchor.workspace.Tercio as Program<Tercio>;
  const provider = anchor.getProvider() as anchor.AnchorProvider;
  const arciumProgram = getArciumProgram(provider);

  type Event = anchor.IdlEvents<(typeof program)["idl"]>;
  const awaitEvent = async <E extends keyof Event>(
    eventName: E,
  ): Promise<Event[E]> => {
    let listenerId: number;
    const event = await new Promise<Event[E]>((res) => {
      listenerId = program.addEventListener(eventName, (event) => res(event));
    });
    await program.removeEventListener(listenerId);
    return event;
  };

  const arciumEnv = getArciumEnv();
  const clusterAccount = getClusterAccAddress(arciumEnv.arciumClusterOffset);
  // Project test wallet — also the [provider] wallet in Anchor.toml, so it
  // doubles as the deploy/payer key.
  const owner = readKpJson(path.join(__dirname, "..", "test-wallet.json"));

  // Shared arcium accounts for any queue_computation call against `circuit`.
  const arciumAccountsFor = (circuit: string, computationOffset: anchor.BN) => ({
    computationAccount: getComputationAccAddress(
      arciumEnv.arciumClusterOffset,
      computationOffset,
    ),
    clusterAccount,
    mxeAccount: getMXEAccAddress(program.programId),
    mempoolAccount: getMempoolAccAddress(arciumEnv.arciumClusterOffset),
    executingPool: getExecutingPoolAccAddress(arciumEnv.arciumClusterOffset),
    compDefAccount: getCompDefAccAddress(
      program.programId,
      Buffer.from(getCompDefAccOffset(circuit)).readUInt32LE(),
    ),
  });

  const gamePda = (creator: PublicKey, id: anchor.BN) =>
    PublicKey.findProgramAddressSync(
      [GAME_SEED, creator.toBuffer(), id.toArrayLike(Buffer, "le", 8)],
      program.programId,
    )[0];

  const playerRecordPda = (game: PublicKey, player: PublicKey) =>
    PublicKey.findProgramAddressSync(
      [PLAYER_SEED, game.toBuffer(), player.toBuffer()],
      program.programId,
    )[0];

  // Encrypt a single pick (1..=100) for the MXE, returning the ciphertext + the
  // x25519 pubkey + nonce the on-chain instruction expects.
  const encryptPick = (mxePublicKey: Uint8Array, pick: number) => {
    const priv = x25519.utils.randomSecretKey();
    const pub = x25519.getPublicKey(priv);
    const shared = x25519.getSharedSecret(priv, mxePublicKey);
    const cipher = new RescueCipher(shared);
    const nonce = randomBytes(16);
    const ct = cipher.encrypt([BigInt(pick)], nonce);
    return {
      encPick: Array.from(ct[0]) as number[],
      publicKey: Array.from(pub) as number[],
      nonce: new anchor.BN(deserializeLE(nonce).toString()),
    };
  };

  before("Initialize computation definitions", async () => {
    // The fresh test wallet starts empty on localnet, so top it up.
    await airdrop(provider, owner.publicKey, 100);
    for (const circuit of ["init_picks", "add_pick", "settle"]) {
      console.log(`Initializing comp def for ${circuit}`);
      await initCompDef(circuit);
    }
  });

  it("plays a full game and pays the winner", async () => {
    const mxePublicKey = await getMXEPublicKeyWithRetry(
      provider,
      program.programId,
    );

    // Create the game.
    const id = new anchor.BN(randomBytes(8));
    const numPlayers = 3;
    const entryFee = new anchor.BN(0.1 * LAMPORTS_PER_SOL);
    const timeout = new anchor.BN(3600);
    const game = gamePda(owner.publicKey, id);

    const createOffset = new anchor.BN(randomBytes(8), "hex");
    const gameCreated = awaitEvent("gameCreated");
    await program.methods
      .createGame(createOffset, id, numPlayers, entryFee, timeout)
      .accountsPartial({
        creator: owner.publicKey,
        game,
        ...arciumAccountsFor("init_picks", createOffset),
      })
      .signers([owner])
      .rpc({ skipPreflight: true, commitment: "confirmed" });
    await awaitComputationFinalization(
      provider,
      createOffset,
      program.programId,
      "confirmed",
    );
    await gameCreated;
    console.log("Game created:", game.toBase58());

    // Three picks: 50, 25, 10. sum = 85, target = 2*85/(3*3) ~= 18.9.
    // |9*pick - 170|: 50->280, 25->55, 10->80, so slot 1 (pick 25) wins.
    const picks = [50, 25, 10];
    const players: Keypair[] = [];
    for (let slot = 0; slot < numPlayers; slot++) {
      const player = Keypair.generate();
      players.push(player);
      await airdrop(provider, player.publicKey, 1);

      const { encPick, publicKey, nonce } = encryptPick(
        mxePublicKey,
        picks[slot],
      );
      const pickOffset = new anchor.BN(randomBytes(8), "hex");
      await program.methods
        .playerPick(pickOffset, encPick, publicKey, nonce)
        .accountsPartial({
          player: player.publicKey,
          game,
          playerRecord: playerRecordPda(game, player.publicKey),
          ...arciumAccountsFor("add_pick", pickOffset),
        })
        .signers([player])
        .rpc({ skipPreflight: true, commitment: "confirmed" });
      await awaitComputationFinalization(
        provider,
        pickOffset,
        program.programId,
        "confirmed",
      );
      console.log(`Player ${slot} picked (encrypted ${picks[slot]})`);
    }

    let gameAcc = await program.account.game.fetch(game);
    expect(gameAcc.joined).to.equal(numPlayers);
    expect(gameAcc.status).to.deep.equal({ full: {} });
    expect(gameAcc.pot.toString()).to.equal(
      entryFee.muln(numPlayers).toString(),
    );

    // Settle and check the revealed winner.
    const settleOffset = new anchor.BN(randomBytes(8), "hex");
    const gameSettled = awaitEvent("gameSettled");
    await program.methods
      .settleGame(settleOffset)
      .accountsPartial({
        payer: owner.publicKey,
        game,
        ...arciumAccountsFor("settle", settleOffset),
      })
      .signers([owner])
      .rpc({ skipPreflight: true, commitment: "confirmed" });
    await awaitComputationFinalization(
      provider,
      settleOffset,
      program.programId,
      "confirmed",
    );
    const settled = await gameSettled;
    console.log(`Settled: winner_slot=${settled.winnerSlot} sum=${settled.sum}`);

    expect(settled.winnerSlot).to.equal(1);
    expect(settled.sum.toString()).to.equal("85");
    expect(settled.winner.toBase58()).to.equal(players[1].publicKey.toBase58());

    gameAcc = await program.account.game.fetch(game);
    expect(gameAcc.hasWinner).to.equal(true);
    expect(gameAcc.status).to.deep.equal({ settled: {} });

    // Winner claims the pot.
    const winner = players[1];
    const pot = BigInt(gameAcc.pot.toString());
    const fee = (pot * PLATFORM_FEE_BPS) / 10_000n;
    const payout = pot - fee;

    const gameBefore = BigInt(await provider.connection.getBalance(game));
    const treasuryBefore = BigInt(
      await provider.connection.getBalance(PLATFORM_TREASURY),
    );
    const winnerBefore = BigInt(
      await provider.connection.getBalance(winner.publicKey),
    );

    await program.methods
      .claimReward()
      .accountsPartial({
        winner: winner.publicKey,
        game,
        playerRecord: playerRecordPda(game, winner.publicKey),
        treasury: PLATFORM_TREASURY,
      })
      .signers([winner])
      .rpc({ commitment: "confirmed" });

    const gameAfter = BigInt(await provider.connection.getBalance(game));
    const treasuryAfter = BigInt(
      await provider.connection.getBalance(PLATFORM_TREASURY),
    );
    const winnerAfter = BigInt(
      await provider.connection.getBalance(winner.publicKey),
    );

    // The game PDA never pays tx fees, so its balance drops by exactly the pot.
    expect((gameBefore - gameAfter).toString()).to.equal(pot.toString());

    // Treasury and winner gains are checked with a little slack: on localnet
    // they can also pick up validator fee-collection credits between blocks.
    const FEE_NOISE = 100_000n; // < 0.0001 SOL
    const treasuryGain = treasuryAfter - treasuryBefore;
    const winnerGain = winnerAfter - winnerBefore;
    expect(absDiff(treasuryGain, fee) < FEE_NOISE).to.equal(true);
    expect(winnerGain > 0n).to.equal(true);
    expect(absDiff(winnerGain, payout) < FEE_NOISE).to.equal(true);

    gameAcc = await program.account.game.fetch(game);
    expect(gameAcc.pot.toString()).to.equal("0");
    console.log(`Winner paid ${payout} lamports, platform fee ${fee}`);
  });

  async function initCompDef(circuit: string): Promise<void> {
    const baseSeed = getArciumAccountBaseSeed("ComputationDefinitionAccount");
    const offset = getCompDefAccOffset(circuit);
    const compDefPDA = PublicKey.findProgramAddressSync(
      [baseSeed, program.programId.toBuffer(), offset],
      getArciumProgramId(),
    )[0];

    const mxeAccount = getMXEAccAddress(program.programId);
    const mxeAcc = await arciumProgram.account.mxeAccount.fetch(mxeAccount);
    const lutAddress = getLookupTableAddress(
      program.programId,
      mxeAcc.lutOffsetSlot,
    );

    // Each circuit has its own init_*_comp_def instruction.
    const methodName = `init${pascal(circuit)}CompDef`;
    await (program.methods as any)
      [methodName]()
      .accounts({
        compDefAccount: compDefPDA,
        payer: owner.publicKey,
        mxeAccount,
        addressLookupTable: lutAddress,
      })
      .signers([owner])
      .rpc({ commitment: "confirmed" });

    const rawCircuit = fs.readFileSync(`build/${circuit}.arcis`);
    await uploadCircuit(
      provider,
      circuit,
      program.programId,
      rawCircuit,
      true,
      500,
      {
        skipPreflight: true,
        preflightCommitment: "confirmed",
        commitment: "confirmed",
      },
    );
  }
});

function absDiff(a: bigint, b: bigint): bigint {
  return a > b ? a - b : b - a;
}

// init_picks -> InitPicks ; add_pick -> AddPick ; settle -> Settle
function pascal(s: string): string {
  return s
    .split("_")
    .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
    .join("");
}

async function airdrop(
  provider: anchor.AnchorProvider,
  to: PublicKey,
  sol: number,
): Promise<void> {
  const sig = await provider.connection.requestAirdrop(
    to,
    sol * LAMPORTS_PER_SOL,
  );
  const bh = await provider.connection.getLatestBlockhash();
  await provider.connection.confirmTransaction(
    { signature: sig, ...bh },
    "confirmed",
  );
}

async function getMXEPublicKeyWithRetry(
  provider: anchor.AnchorProvider,
  programId: PublicKey,
  maxRetries: number = 20,
  retryDelayMs: number = 500,
): Promise<Uint8Array> {
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      const mxePublicKey = await getMXEPublicKey(provider, programId);
      if (mxePublicKey) return mxePublicKey;
    } catch (error) {
      console.log(`Attempt ${attempt} failed to fetch MXE public key:`, error);
    }
    if (attempt < maxRetries) {
      await new Promise((r) => setTimeout(r, retryDelayMs));
    }
  }
  throw new Error(`Failed to fetch MXE public key after ${maxRetries} attempts`);
}

function readKpJson(path: string): anchor.web3.Keypair {
  const file = fs.readFileSync(path);
  return anchor.web3.Keypair.fromSecretKey(
    new Uint8Array(JSON.parse(file.toString())),
  );
}

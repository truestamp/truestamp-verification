# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Generator.Cases.Drand do
  @moduledoc """
  The offline cases of drand signatures (SPEC.md 6.5 and 13.3), with the drand cases of SHAPE
  and POLICY that the shape of a drand object needs. Every drand object in them is D0, a real
  round of drand testnet, or a change to it whose invalidity is certain (Generator.Drand), and
  each case is run under both methods of SPEC.md 6.5: `expected` is the signature method's
  output and `expected_read` the read method's, wherever the two differ.

  Each case changes a sound proof, makes the values that depend on the change agree again
  (Generator.Edit), and is signed again by VECTOR_KEY under the keyring `test`. The positions
  of a drand object: `/subject/entropy` of entropy_drand, `/witnesses/entropy_drand` of
  item-rotation-witness (whose /block, h6, is alone in its epoch, E3, committed to Stellar
  only) and `/observations/entropy_drand/entropy` of the beacon.

  - **drand signatures** (`drand-<refusal>-<position>`). Each refusal of Generator.Drand on
    testnet, at each position: one bit flipped; `round` one more and one less, the signature
    kept; the next round's genuine signature; a genuine round of drand mainnet with its
    `network` left `testnet`; the identity; the compression flag cleared; the infinity flag
    set beside a nonzero x; x + p; an x with no square root; the sign flag inverted; and the
    order-3 torsion forgery. Under the signature method each fails
    `drand_signature_invalid` at the object's `signature`, the one failing row; under the read
    method DERIVE passes, the object's SOURCES row is `skip offline`, and nothing fails.
  - **SHAPE** (`shape-drand-`), `shape_invalid` at the value, at the item's drand witness: a
    signature of 192 hex characters, the testnet chain's public key, a compressed G2 point
    where a G1 point belongs; and a `round` of 0, which the schema keeps above 0. Past the
    SHAPE stop the signature check refuses each too (step 1 of DrandVerify for the length, and
    round 0, drand's genesis, has no signature), its knock-on failure. The capital letter and
    the `\\n` on the end of a signature are Generator.Cases.Shape's, beside the other pattern
    classes.
  - **POLICY** (`policy-...-entropy_drand`), `network_mismatch` at the object's `network`, at
    each position: D0 with its `network` set to `mainnet` under the pin `testnet`. DrandVerify
    takes the key of the pin, never of the object (SPEC.md 10.2 step 9 (f)), so the signature
    check passes and POLICY alone fails, under the signature method too.
  """

  @behaviour Generator.Cases.Class

  alias Generator.{Case, Drand, Edit}

  @dsi "drand_signature_invalid"

  # Each position of a drand object: its word, the sound proof, the object's pointer, and how
  # the values above a changed object are made to agree again (agree/2).
  @positions [
    {"subject", "entropy_drand", "/subject/entropy", :subject},
    {"witness", "item-rotation-witness", "/witnesses/entropy_drand", :witness},
    {"observation", "beacon", "/observations/entropy_drand/entropy", :observation}
  ]

  @impl true
  def codes, do: [@dsi]

  @impl true
  def cases(%{sound: sound}) do
    List.flatten([signatures(sound), shape(sound), policy(sound)])
  end

  # drand signatures.

  defp signatures(sound) do
    for refusal <- Drand.refusals(),
        refusal.network == "testnet",
        {word, name, e, agree} <- @positions do
      proof =
        sound[name].proof
        |> Edit.put(e <> "/payload/round", refusal.round)
        |> Edit.put(e <> "/payload/signature", refusal.signature)
        |> agree(agree)

      part = e <> "/payload/signature"

      Case.new("drand-#{refusal.id}-#{word}",
        proof: {:served, Case.sign(proof)},
        defect: {:fail, @dsi, part, "DERIVE"},
        label: "failed",
        read: [
          defect: {:passes, [{"skip", "offline", e, "SOURCES"}]},
          label: "supplied-keyring"
        ]
      )
    end
  end

  defp agree(proof, :subject), do: Edit.resubject(proof)
  defp agree(proof, :witness), do: Edit.rewitness(proof, "entropy_drand")
  defp agree(proof, :observation), do: Edit.reobservation(proof, "entropy_drand")

  # SHAPE: the item's drand witness, made to agree, with a value off its class.

  defp shape(sound) do
    proof = sound["item"].proof
    e = "/witnesses/entropy_drand"
    signature = e <> "/payload/signature"
    round = e <> "/payload/round"
    g2 = Drand.chain("testnet")["public_key"]

    [
      {"shape-drand-signature_192_hex", signature, g2},
      {"shape-drand-round_zero", round, 0}
    ]
    |> Enum.map(fn {id, pointer, value} ->
      edited = proof |> Edit.put(pointer, value) |> Edit.rewitness("entropy_drand")

      Case.new(id,
        proof: {:served, Case.sign(edited)},
        defect: {:fail, "shape_invalid", pointer, "SHAPE"},
        knock_on: [{@dsi, signature, "DERIVE"}]
      )
    end)
  end

  # POLICY: D0 labelled mainnet under the pin testnet.

  defp policy(sound) do
    for {word, name, e, agree} <- @positions do
      id = %{"subject" => "subject", "witness" => "witnesses", "observation" => "observations"}

      proof = sound[name].proof |> Edit.put(e <> "/network", "mainnet") |> agree(agree)

      Case.new("policy-#{id[word]}-entropy_drand",
        proof: {:served, Case.sign(proof)},
        defect: {:fail, "network_mismatch", e <> "/network", "POLICY"}
      )
    end
  end
end

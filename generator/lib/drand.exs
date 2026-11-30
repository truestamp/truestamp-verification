# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Generator.Drand do
  @moduledoc """
  drand (SPEC.md 6.5), as far as the generator can know it without BLS12-381 arithmetic,
  which it never does: the chains spec/drand-chains.json pins, their round times, the real
  rounds of known_answers/drand.json, and the refusals made from them.

  A drand signature cannot be made without the chain's nodes, so every drand object in the
  vectors is a real round, captured from the relays (known_answers/drand.json), or a change to
  one whose invalidity is certain. So the generator knows whether DrandVerify passes by
  construction, and verify/3 is that knowledge, not a computation:

  - steps 1 to 3 it reads from the bytes: the pattern DRANDSIG, the three flags, and x below
    p;
  - a real round of the chain passes, and only with its own signature: a BLS signature under
    one key is unique for its message, and DrandVerify accepts one encoding of each point;
  - each refusal below fails at its step, which known_answers/drand.json gives for the three
    that need curve arithmetic (the torsion forgery, an x with no square root, and a flipped
    bit, whose decoded point is outside G1), and which follows from the construction for the
    others: a genuine signature of another round or another chain, or the signature negated,
    is a point of G1 that fails only the pairing check of step 7;
  - a round below 1, such as drand's genesis, round 0, has no signature;
  - anything else raises, since the generator cannot say.

  check/1 holds this to what can be checked without the curve: each refusal is rebuilt from
  the real rounds and matches its step at steps 1 to 3, and whether x^3 + 4 is a square mod p,
  read by Euler's criterion, agrees with the step each refusal names; each pinned chain's hash
  is drand's construction of it; and every real round is distinct.
  """

  import Bitwise
  import Generator.Check

  alias Generator.Spec

  @p 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
  @scheme "bls-unchained-g1-rfc9380"

  # The round every drand object of the sound proofs carries, D0 (Generator.Chain), and the
  # rounds around it.
  @d0 33_718_272

  # A round of drand mainnet at the same instant as D0, whose genuine signature some refusals
  # put on testnet.
  @mainnet_round 32_527_915

  @doc "The field prime p of BLS12-381 (SPEC.md 6.5)."
  def p, do: @p

  @doc "The round of D0, the drand round of the sound proofs, on drand testnet."
  def d0, do: @d0

  @doc "The chains of spec/drand-chains.json, by network."
  def chains, do: Spec.read("drand-chains.json")

  @doc "The chain of `network`."
  def chain(network), do: Map.fetch!(chains(), network)

  @doc "The round time T(n) of round `n` of the chain of `network`, in Unix seconds."
  def round_time(network, n) do
    %{"genesis_time" => genesis, "period" => period} = chain(network)
    genesis + (n - 1) * period
  end

  @doc "The round time of round `n` of the chain of `network`, written as a TIME."
  def round_text(network, n),
    do: network |> round_time(n) |> DateTime.from_unix!() |> DateTime.to_iso8601()

  @doc """
  The round of the chain of `network` whose round time is the latest at or before `unix`.
  """
  def round_at(network, unix) do
    %{"genesis_time" => genesis, "period" => period} = chain(network)
    div(unix - genesis, period) + 1
  end

  # The known answers.

  @doc "The value of known_answers/drand.json, read once per run."
  def known do
    case Process.get({__MODULE__, :known}) do
      nil ->
        path = Path.join(Spec.root(), "generator/known_answers/drand.json")
        value = path |> File.read!() |> Spec.json!("generator/known_answers/drand.json")
        Process.put({__MODULE__, :known}, value)
        value

      value ->
        value
    end
  end

  @doc "The real rounds, each `%{network, round, signature, relays}`, as the relays served them."
  def rounds do
    for r <- known()["rounds"],
        do: %{
          network: r["network"],
          round: r["round"],
          signature: r["signature"],
          relays: r["relays"]
        }
  end

  @doc "The signature of real round `n` of `network`, or nil when the known answers lack it."
  def real(network, n) do
    Enum.find_value(rounds(), fn r ->
      if r.network == network and r.round == n, do: r.signature
    end)
  end

  @doc "The real signature of round `n` of `network`, which the known answers must hold."
  def real!(network, n) do
    real(network, n) ||
      raise ArgumentError, "known_answers/drand.json holds no round #{n} of drand #{network}"
  end

  defp construction(id) do
    Enum.find(known()["constructions"], &(&1["id"] == id)) ||
      raise ArgumentError, "known_answers/drand.json holds no construction #{id}"
  end

  @doc """
  The refusals of DrandVerify, each `%{id, network, round, signature, step, about}`: changes
  to the real rounds whose invalidity is certain, every one under drand testnet, the pin of
  the environment `test`, but the last, mainnet's torsion forgery. The corpus and the cases of
  SPEC.md 13.3 take theirs from here.
  """
  def refusals do
    d0 = real!("testnet", @d0)
    torsion = construction("torsion")
    no_root = construction("no_square_root")
    flipped = construction("flipped_bit")
    mainnet_torsion = construction("torsion-mainnet")

    [
      {"flipped_bit", @d0, flipped["signature"], flipped["step"],
       "one bit of a real signature flipped, the lowest of its last byte"},
      {"round_plus_one", @d0 + 1, d0, 7, "a real signature under the round after its own"},
      {"round_minus_one", @d0 - 1, d0, 7, "a real signature under the round before its own"},
      {"other_round_signature", @d0, real!("testnet", @d0 + 1), 7,
       "the real signature of the next round under this round"},
      {"mainnet_round", @mainnet_round, real!("mainnet", @mainnet_round), 7,
       "a real round of drand mainnet under the key of drand testnet"},
      {"identity", @d0, "c0" <> String.duplicate("00", 47), 2,
       "the identity: the compression and infinity flags set, x zero"},
      {"compression_cleared", @d0, flags(d0, &(&1 &&& 0x7F)), 2,
       "a real signature with its compression flag cleared"},
      {"infinity_with_x", @d0, flags(d0, &(&1 ||| 0x40)), 2,
       "a real signature with its infinity flag set beside its nonzero x"},
      {"x_plus_p", @d0, x_plus_p(d0), 3,
       "a real signature's x plus p, which still fits in 381 bits: a second spelling of the point"},
      {"no_square_root", @d0, no_root["signature"], no_root["step"],
       "an x for which x^3 + 4 is not a square mod p"},
      {"sign_flipped", @d0, flags(d0, &bxor(&1, 0x20)), 7,
       "a real signature with its sign flag inverted: the negated point, in G1"},
      {"torsion", @d0, torsion["signature"], torsion["step"],
       "the order-3 torsion forgery: a real signature plus (0, 2), outside G1"}
    ]
    |> Enum.map(fn {id, round, signature, step, about} ->
      %{id: id, network: "testnet", round: round, signature: signature, step: step, about: about}
    end)
    |> Kernel.++([
      %{
        id: "torsion-mainnet",
        network: "mainnet",
        round: mainnet_torsion["round"],
        signature: mainnet_torsion["signature"],
        step: mainnet_torsion["step"],
        about: "drand-ex's torsion forgery: mainnet round 1's signature plus (0, 2)"
      }
    ])
  end

  @doc "The refusal `id`."
  def refusal(id), do: Enum.find(refusals(), &(&1.id == id)) || raise(ArgumentError, id)

  defp flags(hex, change) do
    <<first, rest::binary>> = Base.decode16!(hex, case: :lower)
    Base.encode16(<<change.(first), rest::binary>>, case: :lower)
  end

  defp x_plus_p(hex) do
    <<flags::3, x::381>> = Base.decode16!(hex, case: :lower)
    if x + @p >= 1 <<< 381, do: raise(ArgumentError, "x + p does not fit in 381 bits")
    Base.encode16(<<flags::3, x + @p::381>>, case: :lower)
  end

  # The oracle.

  @doc """
  Whether DrandVerify (SPEC.md 6.5) passes for round `round` and signature `signature` under
  the key of the chain of `network`: `:pass`, or `{:fail, step}`. Raises when the generator
  cannot know.
  """
  def verify(network, round, signature) do
    case decoding(signature) do
      {:fail, step} ->
        {:fail, step}

      # A round below 1, such as drand's genesis, round 0, has no signature. SHAPE refuses
      # such a round, so only a run past that stop meets one (Generator.Model.past/3).
      :ok when not (is_integer(round) and round >= 1) ->
        {:fail, 7}

      :ok ->
        known_verdict(network, round, signature)
    end
  end

  # Steps 1 to 3, from the bytes.
  defp decoding(signature) do
    if Spec.class?("DRANDSIG", signature) do
      <<compression::1, infinity::1, _sign::1, x::381>> = Base.decode16!(signature, case: :lower)

      cond do
        compression != 1 or infinity != 0 -> {:fail, 2}
        x >= @p -> {:fail, 3}
        true -> :ok
      end
    else
      {:fail, 1}
    end
  end

  defp known_verdict(network, round, signature) do
    refused =
      Enum.find(refusals(), fn r ->
        r.network == network and r.round == round and r.signature == signature
      end)

    cond do
      real(network, round) == signature ->
        :pass

      refused != nil ->
        {:fail, refused.step}

      true ->
        raise ArgumentError,
              "the generator cannot say whether drand #{network} round #{round} with signature #{signature} verifies"
    end
  end

  # The pins.

  @doc """
  The failures of the load checks of SPEC.md 6.5 on `chains`, a value of
  spec/drand-chains.json, that need no curve: the scheme, a period of at least 1, and the
  chain hash, SHA-256 of uint32_be(period) || int64_be(genesis_time) || public_key ||
  genesis_seed || beacon_id.
  """
  def load_failures(chains) do
    for {network, chain} <- Enum.sort(chains),
        failure <- [
          expect("drand #{network}: its scheme", chain["scheme"], @scheme),
          truth("drand #{network}: a period of at least 1", chain["period"] >= 1),
          expect(
            "drand #{network}: its chain hash, recomputed",
            chain_hash(chain),
            chain["chain_hash"]
          )
        ],
        do: failure
  end

  @doc "drand's construction of a chain's hash from its pins (SPEC.md 6.5)."
  def chain_hash(chain) do
    :crypto.hash(:sha256, [
      <<chain["period"]::unsigned-big-32, chain["genesis_time"]::signed-big-64>>,
      Base.decode16!(chain["public_key"], case: :lower),
      Base.decode16!(chain["genesis_seed"], case: :lower),
      chain["beacon_id"]
    ])
    |> Base.encode16(case: :lower)
  end

  # The corpus.

  @doc """
  vectors/corpus/drand.json (SPEC.md 13.2): an array of cases of DrandVerify, each `{about, id,
  network, round, signature, step, verify}`, `step` only beside `fail`: the real rounds of
  both chains, which pass, then each refusal, which fails at its step.
  """
  def corpus do
    passes =
      for r <- Enum.sort_by(rounds(), &{&1.network, &1.round}) do
        %{
          "about" => "Round #{r.round} of drand #{r.network}, as its relays serve it.",
          "id" => "pass-#{r.network}-#{r.round}",
          "network" => r.network,
          "round" => r.round,
          "signature" => r.signature,
          "verify" => "pass"
        }
      end

    refusals =
      for r <- Enum.sort_by(refusals(), &{&1.step, &1.id}) do
        %{
          "about" => "Under drand #{r.network}: #{r.about}.",
          "id" => "step_#{r.step}-#{r.id}",
          "network" => r.network,
          "round" => r.round,
          "signature" => r.signature,
          "step" => r.step,
          "verify" => "fail"
        }
      end

    passes ++ refusals
  end

  @doc """
  The failures of vectors/corpus/drand.json, `value` as read back from its bytes: each case in
  its form, every network one spec/drand-chains.json pins, every round at least 1 and every
  signature 96 hex characters, so DRANDSIG and step 1 pass; each verdict the oracle's
  (verify/3); real rounds of both chains among the passes; and every step of DrandVerify past
  step 1 among the refusals.
  """
  def corpus_failures(value) when is_list(value) do
    ids = Enum.map(value, & &1["id"])

    List.flatten([
      expect("corpus/drand.json: ids given twice", ids -- Enum.uniq(ids), []),
      for c <- value do
        label = "corpus/drand.json: #{c["id"]}"

        members =
          if c["verify"] == "fail",
            do: ~w(about id network round signature step verify),
            else: ~w(about id network round signature verify)

        verdict = verify(c["network"], c["round"], c["signature"])

        [
          expect("#{label}: its members", c |> Map.keys() |> Enum.sort(), members),
          truth("#{label}: its network is pinned", Map.has_key?(chains(), c["network"])),
          truth("#{label}: a round of at least 1", is_integer(c["round"]) and c["round"] >= 1),
          truth("#{label}: a DRANDSIG", Spec.class?("DRANDSIG", c["signature"])),
          case c["verify"] do
            "pass" -> expect("#{label}: its verdict", verdict, :pass)
            _fail -> expect("#{label}: its verdict", verdict, {:fail, c["step"]})
          end
        ]
      end,
      expect(
        "corpus/drand.json: the chains of its passes",
        value
        |> Enum.filter(&(&1["verify"] == "pass"))
        |> Enum.map(& &1["network"])
        |> Enum.uniq()
        |> Enum.sort(),
        chains() |> Map.keys() |> Enum.sort()
      ),
      expect(
        "corpus/drand.json: the steps of its refusals",
        value
        |> Enum.filter(&(&1["verify"] == "fail"))
        |> Enum.map(& &1["step"])
        |> Enum.uniq()
        |> Enum.sort(),
        [2, 3, 4, 5, 7]
      )
    ])
  end

  def corpus_failures(_value), do: ["corpus/drand.json is not an array"]

  # The check.

  @doc """
  The failures of the drand checks: the load checks pass on spec/drand-chains.json and refuse
  it with one character of a public key changed; the real rounds are distinct and in their
  class; each refusal is no real round, matches its step wherever steps 1 to 3 can be read, and
  Euler's criterion agrees with its step; and the oracle refuses a signature it does not know.
  """
  def check do
    chains = chains()
    key = chains["testnet"]["public_key"]
    <<first, rest::binary>> = key

    typo =
      put_in(
        chains,
        ["testnet", "public_key"],
        <<if(first == ?a, do: ?b, else: ?a), rest::binary>>
      )

    keys = for r <- rounds(), do: {r.network, r.round}

    List.flatten([
      load_failures(chains),
      truth("the drand load checks refuse a public key mistyped", load_failures(typo) != []),
      expect("drand rounds held twice", keys -- Enum.uniq(keys), []),
      for r <- rounds() do
        [
          truth(
            "drand #{r.network} round #{r.round}: its signature is a DRANDSIG",
            Spec.class?("DRANDSIG", r.signature)
          ),
          truth(
            "drand #{r.network} round #{r.round}: its network is pinned",
            Map.has_key?(chains, r.network)
          ),
          expect("drand #{r.network} round #{r.round}: steps 1 to 3", decoding(r.signature), :ok),
          expect(
            "drand #{r.network} round #{r.round}: x^3 + 4 is a square",
            square?(r.signature),
            true
          ),
          truth(
            "drand #{r.network} round #{r.round}: read from two relays",
            length(r.relays) == 2
          )
        ]
      end,
      for r <- refusals() do
        label = "drand refusal #{r.id}"

        [
          truth("#{label}: no real round", real(r.network, r.round) != r.signature),
          case decoding(r.signature) do
            {:fail, step} -> expect("#{label}: the step steps 1 to 3 give", step, r.step)
            :ok -> truth("#{label}: steps 1 to 3 pass, so its step is 4 or later", r.step >= 4)
          end,
          if(r.step >= 4,
            do:
              expect(
                "#{label}: x^3 + 4 is a square exactly when its step is past 4",
                square?(r.signature),
                r.step > 4
              ),
            else: []
          )
        ]
      end,
      truth(
        "the drand oracle refuses to judge a signature it does not know",
        try do
          verify("testnet", @d0 + 2, real!("testnet", @d0))
          false
        rescue
          ArgumentError -> true
        end
      )
    ])
  end

  # Euler's criterion: x^3 + 4 is a square mod p when (x^3 + 4)^((p - 1) / 2) is 1. Integer
  # arithmetic on the bytes, with no point on the curve.
  defp square?(hex) do
    <<_flags::3, x::381>> = Base.decode16!(hex, case: :lower)
    v = rem(x * x * x + 4, @p)
    v == 0 or :binary.decode_unsigned(:crypto.mod_pow(v, div(@p - 1, 2), @p)) == 1
  end
end

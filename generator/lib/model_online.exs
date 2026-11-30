# Copyright (c) 2026 Truestamp, Inc.
# SPDX-License-Identifier: Apache-2.0

defmodule Generator.Model.Online do
  @moduledoc """
  The online part of the expected-output model (Generator.Model), for a case whose `config`
  names a replay file (SPEC.md 13.2). The file answers every read the run makes, and stands as
  the operator-pinned source for each Stellar and Bitcoin network whose identity read it holds.
  Like the rest of the model it is the generator's own reading of SPEC.md, shared with no
  verifier:

  - Step 0 (SPEC.md 10.2): for each Stellar and Bitcoin network the case pins, as a
    commitment pin or an entropy pin, the identity read of each of its sources, every one of
    them made (bad_identities/1). A network has the sources the case's `sources` names for it,
    in their order, under its policy, and otherwise one source, the replay's records that
    name none, under `first` (SPEC.md 9 and 13.2). A value step 0 forbids is
    `configuration_error`, and so is regtest with no identity read, since regtest has no
    default source, and so is a policy whose n is 0 or above the number of its sources. An
    identity read with no usable answer makes that source `skip source_unreachable` for each
    row it serves, and nothing else is read from it. Under E_v `prod` with no keyring option,
    the keyring read at www.truestamp.com (keyring/1), which Generator.Model then loads: a
    read that does not give a keyring passing the load checks, for any reason, binds no key.
  - CHAIN (step 10), by SPEC.md 10.4: each commitment entry, each `genesis.bitcoin`, and the
    status of KEY_EVENT_COMMITMENT from its inputs (SPEC.md 10.3). A top-level entry's row
    that passes carries its candidate for the submitted-before edge.
  - Several sources (SPEC.md 10.4): each CHAIN and SOURCES row's rule made once for each source
    of its network, as if that source were the only one, every read asked of that source, and
    the outcomes combined under the network's policy (combine/2): under `first` the first
    conclusive outcome, the later sources not asked; under `at_least n` and `all`, every source
    asked, then a pass beside a fail or two candidates at different instants
    `skip sources_disagree`, n passes a pass with their candidate, n fails a failure, every
    source skipped with one code that skip, and otherwise `skip sources_incomplete`. With one
    source, every policy gives that source's outcome.
  - SOURCES (step 11): each entropy object it reads, whose row that passes carries its
    candidate for the submitted-after edge. A drand object is read only under the read method
    of SPEC.md 6.5 (Generator.Model leaves it out under the signature method), from the
    relays of the drand entropy pin, which the replay stands as, with no identity read; its
    candidate is the round time computed from the chain's pins, basis `drand_round_read`.
  - WINDOW (step 12), by SPEC.md 11: its row, the `info recorded_time_outside_window` row,
    and the two edges, each the earliest or the latest candidate, and of candidates at one
    instant the first in row order.

  An outcome is `{status, code, candidate}`, where candidate is nil or `%{basis, instant,
  part}`, `instant` the time read at its source's precision (SPEC.md 11.5): a Stellar
  `closed_at` and a NIST `timeStamp` as read, and a Bitcoin median time past, the source's
  report of it (SPEC.md 10.4 and 13.2), formatted as TIME.

  The case cannot be built, and the model raises, when the run makes a read its replay does
  not hold for the source it asks, since a verifier making that read finds no answer (SPEC.md
  13.2), and when the case pins a network other than regtest whose identity read the replay
  does not hold, since a verifier would then read that network from a compiled-in default
  source.
  """

  alias Generator.{BitcoinParse, Bytes, Drand, JCS, Parse, Pointer, Registry, Spec}

  @keyring_url "https://www.truestamp.com/.well-known/keyring.json"
  @top ~w(/commitments/bitcoin /commitments/stellar)

  @doc """
  The replay `config` names, read from `files`, with the case's pins, or nil for an offline
  case: `%{path, answers, pins, configured, sources}`, where `answers` maps each read, as
  `{source, read}` with `source` the record's `source` or nil, to its answer, and
  `configured` each network the case's `sources` names, `{chain, network}`, to its sources
  and policy.
  """
  def replay(config, files) do
    case Map.fetch(config, "online") do
      :error ->
        nil

      {:ok, path} ->
        bytes =
          Map.get(files, "vectors/" <> path) ||
            raise ArgumentError,
                  "the online case's replay #{path} is no file the generator writes"

        %{"reads" => records} = Parse.decode!(bytes)

        %{
          path: path,
          answers: Map.new(records, &{{&1["source"], &1["read"]}, &1["answer"]}),
          pins: Map.fetch!(config, "networks"),
          configured: configured(Map.get(config, "sources", %{})),
          sources: %{}
        }
    end
  end

  # The networks a case's `sources` names, each `{chain, network}` with `%{names, policy,
  # required}`, where `required` is the n of the policy: 1 under `first`, and the number of
  # sources under `all` (SPEC.md 10.4).
  defp configured(sources) do
    for {chain, by_network} <- sources,
        {network, %{"policy" => policy, "sources" => names} = set} <- by_network,
        into: %{} do
      required =
        case policy do
          "first" -> 1
          "all" -> length(names)
          "at_least" -> Map.fetch!(set, "required")
        end

      {{chain, network}, %{names: names, policy: policy, required: required}}
    end
  end

  # The sources of `{chain, network}`: those the case names, or one, nil, the records that name
  # none, under `first`.
  defp set(online, network),
    do: Map.get(online.configured, network, %{names: [nil], policy: "first", required: 1})

  # Step 0.

  @doc """
  Step 0's identity reads for the replay `online`: `{:ok, online}`, with each pinned Stellar
  and Bitcoin network's source `:ok` or `:unreachable`, or `:error`, `configuration_error`,
  when step 0 refuses any of them. An offline case, nil, has no source to confirm.
  """
  def sources(nil), do: {:ok, nil}

  def sources(online) do
    states = identities(online)

    unmet? =
      Enum.any?(online.configured, fn {_network, %{names: names, required: n}} ->
        n not in 1..length(names)//1
      end)

    if unmet? or Enum.any?(states, &match?({_source, :error}, &1)),
      do: :error,
      else: {:ok, %{online | sources: Map.new(states)}}
  end

  @doc """
  Each source of a pinned Stellar and Bitcoin network whose identity read step 0 refuses, in
  the order the model makes them: a value step 0 forbids, or regtest with no identity read.
  A network's one source is `{chain, network}`, and a source the case's `sources` names
  `{chain, network, name}`. Every source's read is made, none stopping the others.
  """
  def bad_identities(online), do: for({source, :error} <- identities(online), do: source)

  # Each source of each pinned network and the state its identity read gives it.
  defp identities(%{pins: pins} = online) do
    for chain <- ~w(bitcoin stellar),
        network <- Enum.uniq([pins["commitment"][chain], pins["entropy"][chain]]),
        network != nil,
        name <- set(online, {chain, network}).names,
        do: {key(chain, network, name), identity(online, {chain, network}, name)}
  end

  # A source by its network and name: `{chain, network}` for a network's one source.
  defp key(chain, network, nil), do: {chain, network}
  defp key(chain, network, name), do: {chain, network, name}

  defp state(online, chain, network, name),
    do: Map.fetch!(online.sources, key(chain, network, name))

  defp identity(online, {chain, network}, name) do
    read = %{"kind" => chain <> "_identity", "network" => network}

    case Map.fetch(online.answers, {name, read}) do
      {:ok, %{"outcome" => "found", "value" => value}} ->
        if allowed?(chain, network, value), do: :ok, else: :error

      {:ok, _no_usable_answer} ->
        :unreachable

      :error when network == "regtest" ->
        :error

      :error ->
        raise ArgumentError,
              "#{online.path} holds no identity read of #{chain} #{network}#{named(name)}, " <>
                "which its case pins, so a verifier would read that network from a default " <>
                "source"
    end
  end

  defp named(nil), do: ""
  defp named(name), do: " from the source #{name}"

  # SPEC.md 10.2 step 0: a source pinned to a chain's production network gives that chain's
  # production value, and a source pinned to any other network does not.
  defp allowed?(chain, network, value) do
    {production_network, field, production_value} = production(chain)
    given = value[field]

    if network == production_network,
      do: given == production_value,
      else: given != production_value
  end

  @doc """
  The production network of `chain`, the field of its identity read, and the value step 0 pins
  for it, read from SPEC.md's text.
  """
  def production("stellar") do
    [_all, passphrase] =
      Regex.run(~r/pinned to `public` M[U]ST give the network passphrase\s+`([^`]+)`/, spec_md())

    {"public", "network_passphrase", passphrase}
  end

  def production("bitcoin") do
    [_all, hash] = Regex.run(~r/pinned to `mainnet` M[U]ST give\s+`([0-9a-f]{64})`/, spec_md())
    {"mainnet", "hash", hash}
  end

  defp spec_md do
    case Process.get({__MODULE__, :spec_md}) do
      nil ->
        text = Spec.spec_md()
        Process.put({__MODULE__, :spec_md}, text)
        text

      text ->
        text
    end
  end

  @doc """
  The keyring read at www.truestamp.com: `{:ok, bytes}`, JCS of the keyring the replay gives,
  which the load checks then judge, or `:failed` when it gives none.
  """
  def keyring(online) do
    case answer(online, nil, %{"kind" => "keyring", "url" => @keyring_url}) do
      %{"outcome" => "found", "value" => %{"keyring" => keyring}} -> {:ok, JCS.encode(keyring)}
      _no_keyring -> :failed
    end
  end

  # CHAIN.

  @doc "The outcome of the CHAIN row at `part`, a commitment entry or a `genesis.bitcoin`."
  def chain(proof, part, online) do
    {chain, read} =
      cond do
        String.ends_with?(part, "/genesis/bitcoin") -> {"bitcoin", &genesis/2}
        String.ends_with?(part, "/bitcoin") -> {"bitcoin", &bitcoin/2}
        true -> {"stellar", &stellar/2}
      end

    network = online.pins["commitment"][chain]
    entry = Pointer.get(proof, part)

    combine(set(online, {chain, network}), fn name ->
      at = %{online: online, network: network, part: part, top?: part in @top, source: name}

      case state(online, chain, network, name) do
        :unreachable -> skip("source_unreachable")
        :ok -> read.(entry, at)
      end
    end)
  end

  # A Stellar commitment entry (SPEC.md 10.4).
  defp stellar(entry, at) do
    read = %{
      "hash" => entry["transaction_hash"],
      "kind" => "stellar_transaction",
      "network" => at.network
    }

    case ask(at, read) do
      %{"outcome" => "found", "value" => transaction} -> transaction(entry, transaction, at)
      %{"outcome" => "not_found"} -> no_transaction(entry["ledger"], at)
      _unreachable -> skip("source_unreachable")
    end
  end

  # Item 2: the transaction found. Its memo is compared with the epoch hash computed here.
  defp transaction(entry, found, at) do
    epoch_hash = Bytes.hex(Registry.record_hash("epoch_hash", entry["epoch"]["record"]))

    holds? =
      found["successful"] == true and found["memo_type"] == "hash" and
        same_bytes?(found["memo"], epoch_hash) and found["ledger"] == entry["ledger"]

    cond do
      not holds? -> fail("chain_mismatch")
      at.top? -> candidate(ledger(at.network, entry["ledger"]), at, &stellar_edge/1)
      true -> pass()
    end
  end

  # Item 3: the transaction not found, then the source's root, then ledger L.
  defp no_transaction(ledger, at) do
    with {:ok, root} <- root(at) do
      cond do
        ledger > root["latest"] - margin() -> skip("not_yet_indexed")
        ledger < root["elder"] -> skip("not_held_by_source")
        true -> held_ledger(ledger, at)
      end
    end
  end

  defp root(at) do
    case ask(at, %{"kind" => "stellar_root", "network" => at.network}) do
      %{"outcome" => "found", "value" => root} -> {:ok, root}
      _unreachable -> skip("source_unreachable")
    end
  end

  defp held_ledger(ledger, at) do
    case ask(at, ledger(at.network, ledger)) do
      %{"outcome" => "found"} -> fail("chain_mismatch")
      %{"outcome" => "not_found"} -> skip("not_held_by_source")
      _unreachable -> skip("source_unreachable")
    end
  end

  # A Bitcoin commitment entry: its block on the best chain, whose hash is the one computed
  # here from the txoutproof's header, and whose transaction count is its `total_txs`.
  defp bitcoin(entry, at) do
    with {:ok, block} <- best_chain(entry["height"], at) do
      <<header::binary-80, total::little-32, _rest::binary>> = Bytes.unhex(entry["txoutproof"])
      computed = BitcoinParse.display(BitcoinParse.sha256d(header))
      holds? = same_bytes?(block["hash"], computed) and block["transaction_count"] == total

      cond do
        not holds? -> fail("chain_mismatch")
        at.top? -> candidate(at_height(at.network, entry["height"] + finality()), at, &btc_edge/1)
        true -> pass()
      end
    end
  end

  # A genesis.bitcoin: items 1 and 2 of the Bitcoin rule, then the hash at its height.
  defp genesis(genesis, at) do
    with {:ok, block} <- best_chain(genesis["height"], at) do
      if same_bytes?(block["hash"], genesis["header_hash"]),
        do: pass(),
        else: fail("chain_mismatch")
    end
  end

  # Items 1 to 3 of the Bitcoin rule: the tip, then the best-chain block at `height`.
  defp best_chain(height, at) do
    case ask(at, %{"kind" => "bitcoin_tip", "network" => at.network}) do
      %{"outcome" => "found", "value" => %{"height" => tip}} -> covered(height, tip, at)
      _unreachable -> skip("source_unreachable")
    end
  end

  defp covered(height, tip, _at) when height > tip, do: skip("not_yet_indexed")

  defp covered(height, tip, at) do
    if tip < height + finality(), do: skip("chain_not_final"), else: block_at(height, at)
  end

  defp block_at(height, at) do
    case ask(at, at_height(at.network, height)) do
      %{"outcome" => "found", "value" => block} -> {:ok, block}
      %{"outcome" => "not_found"} -> skip("not_held_by_source")
      _unreachable -> skip("source_unreachable")
    end
  end

  # The read of a top-level entry's candidate: a read that answers not found leaves the row
  # `skip not_held_by_source` (SPEC.md 10.4, Rows).
  defp candidate(read, at, edge) do
    case ask(at, read) do
      %{"outcome" => "found", "value" => value} -> pass(Map.put(edge.(value), :part, at.part))
      %{"outcome" => "not_found"} -> skip("not_held_by_source")
      _unreachable -> skip("source_unreachable")
    end
  end

  defp stellar_edge(value), do: %{basis: "stellar_ledger_close_read", instant: value["closed_at"]}

  defp btc_edge(value),
    do: %{basis: "bitcoin_median_time_read", instant: bitcoin_time(value["median_time_past"])}

  @doc """
  KEY_EVENT_COMMITMENT's status and code (SPEC.md 10.3) when the external gate is open, from
  its input rows in document order and the run's attribution.
  """
  def key_event_commitment(inputs, attribution) do
    failed = Enum.find(inputs, &(&1.status == "fail"))
    skipped = Enum.find(inputs, &(&1.status == "skip"))

    cond do
      failed != nil -> {"fail", failed.code}
      skipped != nil -> {"skip", skipped.code}
      attribution == "truestamp" -> {"pass", nil}
      true -> {"info", "not_attributable"}
    end
  end

  # SOURCES.

  @doc "The outcome of the SOURCES row at `part`, an entropy object."
  def source(proof, part, online) do
    %{"payload" => payload, "source" => source} = Pointer.get(proof, part)
    network = online.pins["entropy"][source]

    # NIST's Randomness Beacon is one source (SPEC.md 9).
    sources =
      if source == "nist",
        do: %{names: [nil], policy: "first", required: 1},
        else: set(online, {source, network})

    # A drand relay has no identity read (SPEC.md 9), so only a Stellar or Bitcoin source can
    # be unreachable before its first read.
    combine(sources, fn name ->
      at = %{online: online, network: network, part: part, source: name}

      if source in ~w(bitcoin stellar) and state(online, source, network, name) == :unreachable,
        do: skip("source_unreachable"),
        else: entropy(source, payload, at)
    end)
  end

  # Several sources (SPEC.md 10.4): the row's outcome from each source's, `outcome.(name)`,
  # under the network's policy. Under `first` the sources are asked in order until one is
  # conclusive, and no later one is asked; under `at_least n` and `all` every source is asked.
  defp combine(%{policy: "first", names: names}, outcome) do
    names
    |> Enum.reduce_while([], fn name, skipped ->
      case outcome.(name) do
        {status, _code, _candidate} = conclusive when status in ~w(pass fail) ->
          {:halt, conclusive}

        skip ->
          {:cont, [skip | skipped]}
      end
    end)
    |> case do
      skipped when is_list(skipped) -> inconclusive(skipped)
      conclusive -> conclusive
    end
  end

  defp combine(%{names: names, required: n}, outcome) do
    outcomes = Enum.map(names, outcome)
    passes = for {"pass", _code, _candidate} = pass <- outcomes, do: pass
    fails = for {"fail", _code, _candidate} = fail <- outcomes, do: fail

    cond do
      disagree?(passes, fails) -> skip("sources_disagree")
      length(passes) >= n -> hd(passes)
      length(fails) >= n -> hd(fails)
      passes == [] and fails == [] -> inconclusive(outcomes)
      true -> skip("sources_incomplete")
    end
  end

  # Item 1: a pass beside a fail, or two passes with candidates at different instants.
  defp disagree?([_pass | _passes], [_fail | _fails]), do: true

  defp disagree?(passes, _fails),
    do: passes |> Enum.map(&instant/1) |> Enum.uniq() |> length() > 1

  # No source conclusive: the skip every source gave, or `skip sources_incomplete` when they
  # skipped with different codes.
  defp inconclusive(skips) do
    case Enum.uniq(for {"skip", code, _candidate} <- skips, do: code) do
      [code] -> skip(code)
      _codes -> skip("sources_incomplete")
    end
  end

  defp instant({_status, _code, nil}), do: nil
  defp instant({_status, _code, candidate}), do: ms(candidate)

  defp entropy("nist", %{"pulse" => pulse}, at) do
    read = %{
      "chainIndex" => pulse["chainIndex"],
      "kind" => "nist_pulse",
      "pulseIndex" => pulse["pulseIndex"]
    }

    equal? = fn read ->
      same_bytes?(read["outputValue"], pulse["outputValue"]) and
        same_instant?(read["timeStamp"], pulse["timeStamp"])
    end

    edge = &%{basis: "nist_pulse_time_read", instant: &1["timeStamp"]}
    compare(read, at, {equal?, edge}, fn -> skip("not_held_by_source") end)
  end

  defp entropy("stellar", payload, at) do
    equal? = fn read ->
      same_bytes?(read["hash"], payload["hash"]) and
        same_instant?(read["closed_at"], payload["closed_at"])
    end

    absent = fn -> absent_ledger(payload["sequence"], at) end
    compare(ledger(at.network, payload["sequence"]), at, {equal?, &stellar_edge/1}, absent)
  end

  defp entropy("bitcoin", payload, at) do
    read = %{"hash" => payload["hash"], "kind" => "bitcoin_block", "network" => at.network}
    equal? = &(&1["height"] == payload["height"] and &1["time"] == payload["time"])
    compare(read, at, {equal?, &btc_edge/1}, fn -> skip("not_held_by_source") end)
  end

  # A drand round, under the read method: its signature compared byte for byte, and its round
  # time, from the pinned chain, the candidate (SPEC.md 6.5 and 10.4).
  defp entropy("drand", %{"round" => round, "signature" => signature}, at) do
    read = %{"kind" => "drand_round", "network" => at.network, "round" => round}
    equal? = &same_bytes?(&1["signature"], signature)

    edge = fn _read ->
      %{basis: "drand_round_read", instant: Drand.round_text(at.network, round)}
    end

    compare(read, at, {equal?, edge}, fn -> skip("not_held_by_source") end)
  end

  defp compare(read, at, {equal?, edge}, absent) do
    case ask(at, read) do
      %{"outcome" => "found", "value" => value} ->
        if equal?.(value),
          do: pass(Map.put(edge.(value), :part, at.part)),
          else: fail("entropy_mismatch")

      %{"outcome" => "not_found"} ->
        absent.()

      _unreachable ->
        skip("source_unreachable")
    end
  end

  # A Stellar entropy ledger not found: not yet indexed within the margin of the latest ledger
  # a live read of the source's root gives, and otherwise not held.
  defp absent_ledger(sequence, at) do
    with {:ok, root} <- root(at) do
      if sequence > root["latest"] - margin(),
        do: skip("not_yet_indexed"),
        else: skip("not_held_by_source")
    end
  end

  # WINDOW.

  @doc """
  WINDOW's rows, each `{status, code, part}`, and the edges `%{submitted_after,
  submitted_before}` (SPEC.md 11): from `befores` and `afters`, the candidates of the CHAIN and
  SOURCES rows that passed, in row order; `failed?`, whether a row has failed; and the pointer
  and value of the subject's id.
  """
  def window(befores, afters, failed?, {id_part, id}) do
    edges = %{
      submitted_after: edge(afters, :latest),
      submitted_before: edge(befores, :earliest)
    }

    {rows(edges, failed?, {id_part, id_time(id)}), edges}
  end

  defp rows(_edges, true, _id), do: [{"skip", "prior_failure", nil}]

  defp rows(%{submitted_before: nil}, false, _id),
    do: [{"info", "window_not_established", nil}]

  defp rows(%{submitted_after: earlier, submitted_before: later}, false, {id_part, id}) do
    cond do
      earlier != nil and ms(earlier) > ms(later) ->
        [{"fail", "window_inverted", nil}]

      id > ms(later) or (earlier != nil and id < ms(earlier)) ->
        [{"pass", nil, nil}, {"info", "recorded_time_outside_window", id_part}]

      true ->
        [{"pass", nil, nil}]
    end
  end

  # The earliest or the latest candidate, or nil when there is none: of candidates at that
  # instant, the first in row order (SPEC.md 11.1 and 11.2).
  defp edge([], _which), do: nil

  defp edge(candidates, which) do
    instants = Enum.map(candidates, &ms/1)
    extreme = if which == :earliest, do: Enum.min(instants), else: Enum.max(instants)
    Enum.find(candidates, &(ms(&1) == extreme))
  end

  # An instant in milliseconds since the Unix epoch, compared exactly (SPEC.md 11.3).
  defp ms(%{instant: text}), do: ms(text)

  defp ms(text) when is_binary(text) do
    {:ok, time, 0} = DateTime.from_iso8601(text)
    DateTime.to_unix(time, :millisecond)
  end

  # The time inside a UUIDv7 id, in milliseconds: its leftmost 48 bits, `unix_ts_ms`
  # (SPEC.md 11.3).
  defp id_time(<<head::binary-8, "-", middle::binary-4, "-", _rest::binary>>),
    do: String.to_integer(head <> middle, 16)

  # Reads and answers.

  defp ledger(network, sequence),
    do: %{"kind" => "stellar_ledger", "network" => network, "sequence" => sequence}

  defp at_height(network, height),
    do: %{"height" => height, "kind" => "bitcoin_block_at_height", "network" => network}

  # The answer the replay gives the read from the source of `at`, which it must hold.
  defp ask(%{online: online, source: name}, read), do: answer(online, name, read)

  defp answer(online, name, read) do
    case Map.fetch(online.answers, {name, read}) do
      {:ok, answer} ->
        answer

      :error ->
        raise ArgumentError,
              "#{online.path} holds no answer to #{inspect(read)}#{named(name)}, a read its " <>
                "case makes"
    end
  end

  defp pass(candidate \\ nil), do: {"pass", nil, candidate}
  defp skip(code), do: {"skip", code, nil}
  defp fail(code), do: {"fail", code, nil}

  # Hashes compare as the bytes they spell, and times as instants (SPEC.md 10.4).
  defp same_bytes?(a, b) when is_binary(a) and is_binary(b) do
    with {:ok, x} <- Base.decode16(a, case: :mixed),
         {:ok, y} <- Base.decode16(b, case: :mixed) do
      x == y
    else
      :error -> false
    end
  end

  defp same_bytes?(_a, _b), do: false

  defp same_instant?(a, b) when is_binary(a) and is_binary(b), do: ms(a) == ms(b)
  defp same_instant?(_a, _b), do: false

  defp bitcoin_time(unix), do: unix |> DateTime.from_unix!() |> DateTime.to_iso8601()

  defp finality, do: Spec.read("constants.json")["BITCOIN_FINALITY"]
  defp margin, do: Spec.read("constants.json")["STELLAR_INDEX_MARGIN"]
end

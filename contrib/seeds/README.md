# Seeds

Utility to generate the seeds.txt list that is compiled into the client
(see [src/chainparamsseeds.h](/src/chainparamsseeds.h) and other utilities in [contrib/seeds](/contrib/seeds)).

Be sure to update `PATTERN_AGENT` in `makeseeds.py` to include the current version,
and remove old versions as necessary (at a minimum when SeedsServiceFlags()
changes its default return value, as those are the services which seeds are added
to addrman with).

Update `MIN_BLOCKS` in  `makeseeds.py` and the `-m`/`--minblocks` arguments below, as needed.

The seeds compiled into the release are made from the `seeds.txt` dump of a
Bells DNS seeder (the format of sipa's bitcoin-seeder) and AS map data. There
are lists for mainnet and testnet. Run the following commands from the
`/contrib/seeds` directory, with the dumps as `seeds_main.txt` and
`seeds_test.txt`:

```
curl https://raw.githubusercontent.com/asmap/asmap-data/main/latest_asmap.dat > asmap-filled.dat
python3 makeseeds.py -a asmap-filled.dat -s seeds_main.txt > nodes_main.txt
python3 makeseeds.py -a asmap-filled.dat -s seeds_test.txt -m <height> > nodes_test.txt
python3 generate-seeds.py . > ../../src/chainparamsseeds.h
```

The lists can also be edited by hand: one `<address>:<port>` per line. Then only
the last command is needed.

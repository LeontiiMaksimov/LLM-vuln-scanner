Fuzzing i2pd
============

i2pd ships no libFuzzer harnesses. This directory has three hand-written
ones, under i2pd-harnesses/, each driving a parser of attacker-controlled
wire data:

  leaseset2_fuzz.cpp   i2p::data::LeaseSet2(storeType, buf, len, false)
                       - the constructor NetDb::AddLeaseSet2 calls on a
                         DatabaseStore message (store types 3/4/5)
  routerinfo_fuzz.cpp  i2p::data::RouterInfo(buf, len)
                       - RouterInfo blocks from SSU2/NTCP2 and DatabaseStore
  identity_fuzz.cpp    i2p::data::IdentityEx::FromBuffer(buf, len)
                       - the identity at the front of RouterInfos, LeaseSets,
                         I2CP and SAM messages

To use them, copy the files into a fuzz/ directory in an i2pd checkout:

    mkdir -p /path/to/i2pd/fuzz
    cp examples/i2pd-harnesses/*.cpp /path/to/i2pd/fuzz/

The scanner then treats them as project harnesses (a crash through one
needs no model to be believed). config.i2pd.yaml has the build recipe.


WHAT WAS RUN (December 2026, one 4-core / 15 GB machine, as root, so
builds and fuzzers ran as `nobody` under bubblewrap)

  i2pd 55adbe6d6766ec86772acddc57fd53d699b32403 (2026-12-06)
  Ubuntu 24.04: clang-18 1:18.1.3-1ubuntu1, libclang-rt-18-dev, make,
  libssl-dev 3.0.13, zlib1g-dev, boost 1.83.0 (program-options, json,
  url, system), bubblewrap 0.9.0

    apt install clang-18 libclang-rt-18-dev make libssl-dev zlib1g-dev \
        libboost-program-options-dev libboost-json-dev libboost-url-dev \
        libboost-system-dev bubblewrap cflow

    python -m scanner.main --config config.i2pd.yaml \
        --target /path/to/i2pd --workdir /tmp/scan-i2pd \
        --fuzz-only --time-budget 0.5

  The recipe (i2pd's own Makefile building libi2pd.a, libi2pdclient.a,
  libi2pdlang.a with the sanitizer flags) took about 10 minutes on 4
  cores, and all three harnesses linked against those libraries. Short
  slices (5 minutes each) found reproducible crashes; whoever runs a
  scan should triage its findings themselves and report upstream
  privately rather than from the scan output.


AUTO MODE

  These three harnesses also build in `auto` mode (the scanner compiles
  each with only the i2pd files it needs - about 90 each - and links the
  system libraries). Recipe mode is faster and is what config.i2pd.yaml
  uses; auto mode is a fallback that needs no Makefile knowledge. To try
  it, set fuzzing.build.mode: auto with:
    cxxflags: ["-std=c++20"]
    include_dirs: [libi2pd, libi2pd_client, i18n]
    link_args: [-lssl, -lcrypto, -lz, -lboost_program_options,
                -lboost_json, -lboost_url, -lpthread, -latomic]
  and skip_directories including Win32/Windows/Mac/android/ios/qt so the
  closure does not pull in platform code.

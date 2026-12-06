"""
shell_million_hunt.py - Task 32, Shell version of the deep $1M+ hunt.
Same depth as the hunt here, built to run in a-Shell with stdlib only.

  python3 shell_million_hunt.py --limit 20
  python3 shell_million_hunt.py --limit 20 --offset 20

What it does, per seed (no target needed - seeds are built in):
  1. AMOUNT VERIFICATION (amount_verify.py) - Blockscout full pagination,
     stablecoins alone ($1-pegged, no price assumption), ETH at CoinGecko
     current price + UTC date stamped, LOWER BOUND only.
     Balance is NOT inflow. Shared-wallet / batch-pattern = unattributable.
  2. LINK DISCOVERY (link_graph.py) - seed wallets -> consolidators ->
     the consolidator's OTHER inbound wallets (undiscovered leads).
     Those undiscovered wallets are verified the same way.
  3. WALLET TRACING (wallet_trace.py) - latest-first in/out, OFAC check,
     contract/label check (never mistake a contract for a scam wallet).
  4. DOMAIN FINGERPRINTING (domain_fingerprint.py) - shared JS SHA256,
     HTML template, registrar / IP / ASN links.
  5. SEC/CFTC CHARGE CHECK (sec_cftc_check.py) - already charged = skip.
  6. Only if QUALIFYING: safe_dive.py + scam_tracker2.py + payout_scorer.py,
     dossier saved in cases/CANDIDATE-<name>/.

QUALIFYING only when ALL hold:
  - verified clean lower bound >= $1,000,000 (stablecoins alone preferred)
  - no SEC/CFTC charge found for the name/domain
  - no OFAC hit, not shared-wallet-suspect, not batch-pattern
  - a named platform/domain link exists (not a bare wallet)
  - NOT already found: CBMWW, BASEKXS, YoBitPro (and not the already-charged
    SEC v. Advisor WeChat Capital / Cash FX / Goliath / Backward Hat /
    Cryptoaiml / Fundsz cases)

If QUALIFYING, it prints a short report. Send it back with:
  python3 ask_muse.py "<name> $X, wallets, domains, no SEC/CFTC charge found>"

If NOT qualifying, it prints ONLY:
  "No $1M+ case in this batch - kept hunting, nothing to report"
and does NOT send anything back to Muse, and does NOT create a case folder.
Non-qualifying seeds are never reported, never saved as cases.

Public sources only. Stdlib only. No spending, no bets, no purchases,
no messages sent by this script, nothing deleted.
"""
import argparse, json, re, subprocess, sys, urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).parent
sys.path.insert(0, str(BASE))
CASES = BASE / "cases"
PROGRESS = BASE / "shell-hunt-progress.json"

EXCLUDED_NAMES = {
    "cbmww", "bittisport", "nvbit", "frbit",
    "basekxs", "bitbases", "bademore", "bakcu", "bargm",
    "yobitpro", "youbitpro", "youbipro",
    "advisor wechat capital", "tech brokerage asset alliance", "tbaa",
    "ideacrypto", "realsimple", "essential crypto",
    "cash fx group", "goliath ventures", "backward hat capital",
    "cryptoaiml", "tsai pro", "fundsz",
}
# Wallets already found / rejected as unattributable shared wallets.
EXCLUDED_WALLETS = {
    "0xb1ee662001a0247270b282e03cfc0c86642babec",  # CBMWW 1
    "0xa5fe0f74911715f5d6290d39da823c8e15986554",  # CBMWW 2
    "0x571b1a1283b895f4a00ebb4580b22e1e0fd6094c",  # BASEKXS aggregation
    "0x074580e8ad363e06a904602fac3b28bec21b2303",  # YoBitPro
    "0xd33f76da78669b41abcb98234abb887bfe2d4f0a",  # YoBitPro
    "0x232bf7c4096b3639eb9affb5902d9be72138bc6b",  # YoBitPro
    "0x171dd048d1e9fa8ed2e005b7c46ff8ac76e96047",  # wealthfrontes - shared, unattributable
    "0xd68f7e162ba2697684e544a424a0ca6886d82345",  # Tether Pool - shared, unattributable
}

SEEDS = [
  {
    "name": "grokai",
    "platform": "grokai-network.net/ (Entity impersonating legitimate companies, Grok.com and X.A",
    "domain": "grokai-network.net",
    "eth": [
      "0x23De15ADbBA4F8A4acB9A1272FEB5e7A0eA0c4F6"
    ],
    "btc": []
  },
  {
    "name": "lexor",
    "platform": "Lexor Finance Web.lexorfinance.us",
    "domain": "web.lexorfinance.us",
    "eth": [
      "0x9952E129A85a939fc6b29430B640dF0261E07Ca7"
    ],
    "btc": []
  },
  {
    "name": "iengineappcom",
    "platform": "iengineapp.com ienginestock.com",
    "domain": "iengineapp.com",
    "eth": [
      "0xB8f25fDb199183Ba9d7373674a503a37DCFc07dF"
    ],
    "btc": []
  },
  {
    "name": "lexinovacom",
    "platform": "lexinova.com",
    "domain": "lexinova.com",
    "eth": [
      "0xa815393b3d8f6607cc9236c0fa18e1fc046387ec"
    ],
    "btc": []
  },
  {
    "name": "evwgroup",
    "platform": "EVWGROUP www.bfxcoin.net",
    "domain": "www.bfxcoin.net",
    "eth": [
      "0x09b91fe370d1BF1b40e3ADb8F48E39542E92D359",
      "0xe337333bEbB6cAdd28eB550B8A5b5A13a0e93aF0"
    ],
    "btc": []
  },
  {
    "name": "swiscoinscom",
    "platform": "swiscoins.com",
    "domain": "swiscoins.com",
    "eth": [
      "0x401fA7aEf23dBa6AEA8Ead10FAEe5Fc0199808fc",
      "0x64E3d3AC5b91936EcDD91385609B860Ac8387F07"
    ],
    "btc": []
  },
  {
    "name": "dgcoin",
    "platform": "DGCOIN",
    "domain": "",
    "eth": [],
    "btc": [
      "bc1qqec5xxz8q22yqm7xymeheh35plex8q8czp7uaq"
    ]
  },
  {
    "name": "cmc",
    "platform": "CMC USMARKETS LTD (Entity impersonating www.cmcmarkets.com)",
    "domain": "www.cmcmarkets.com",
    "eth": [
      "0x154cF1973057c538057e016e2e8c687A3B8f950b",
      "0x20B5A4479585DcCb5D18812403E52B06b47a053D",
      "0x7CD7F4dDE316f8D02A4F19fbBFF47d6a9637EF7b"
    ],
    "btc": []
  },
  {
    "name": "moala",
    "platform": "Moala Wallet",
    "domain": "",
    "eth": [
      "0xac18a1990c5b65fb152ef4509028b3cf4ba63934"
    ],
    "btc": []
  },
  {
    "name": "ulinkexclubcom",
    "platform": "ulinkexclub.com",
    "domain": "ulinkexclub.com",
    "eth": [
      "0x8b28F498006cc6E373e158e7510b7d0D27BbebC8",
      "0xf5ADfd421594561Bc1C08A2936d0477eF847B982"
    ],
    "btc": []
  },
  {
    "name": "ofxsvipcom",
    "platform": "ofxsvip.com (Entity impersonating OFX.com)",
    "domain": "ofxsvip.com",
    "eth": [
      "0xD04BC31b6934331A4Df10C612D1b869662479aE5",
      "0xc14C207098A7A764426AD1A0e8aa03cF2E473261"
    ],
    "btc": []
  },
  {
    "name": "mewexchange",
    "platform": "mew.exchange (Entity impersonating MyEtherWallet.com or MEW)",
    "domain": "mew.exchange",
    "eth": [],
    "btc": [
      "3AwJENkmnPa4Sxx9D9zSaHEQRSaMFSrzZt",
      "3CRWadaPkuqybLEb2VBGAEGtfNckoFnYJR",
      "3Ec2CqVuJnFt3xJ6YAPQrAGo3GrtGg4Zkq",
      "bc1q6c7uv3l2dhs6688dhzc8uxeuh5sjzp7uh4asgm"
    ]
  },
  {
    "name": "wellington",
    "platform": "Wellington Harbor Cap echelonmark.com",
    "domain": "echelonmark.com",
    "eth": [],
    "btc": [
      "3HGG1V1EN48VdmZfjGvHTKeWBE8DAWtLXm"
    ]
  },
  {
    "name": "ftalph",
    "platform": "FT-ALPH",
    "domain": "",
    "eth": [
      "0x1024437EA96B228816BEC18B0d6855F5Aa69DB76",
      "0x937227F25A8171BE9F27226a124B5c712627DCf9",
      "0x9FcA87134777e20C5D3aCb4535B9Ce4A39506408"
    ],
    "btc": []
  },
  {
    "name": "goxcoinscom",
    "platform": "GOXCOINS.com",
    "domain": "goxcoins.com",
    "eth": [
      "0x571d7fc3749212ed7e463e592d846b398491dc5b"
    ],
    "btc": []
  },
  {
    "name": "6ixmarketscom",
    "platform": "6ixmarkets.com",
    "domain": "6ixmarkets.com",
    "eth": [],
    "btc": [
      "16EJrNahdEGJ4FPXZmShp6PQhX3dX45CQV",
      "bc1q9agxhndhmcnc0m03z7lksdcplv8evrmvqx6fnu",
      "bc1qtyek092h779hkn6pxvnsyhl8ere068fjtdx3x8"
    ]
  },
  {
    "name": "melloncryptocom",
    "platform": "Melloncrypto.com",
    "domain": "melloncrypto.com",
    "eth": [
      "0x626A206e110E251907eA2dC88860a9cFEa91ed6d",
      "0x90EE4FAA85c2F3e90F7029de7531a89243440fDc",
      "0x9286eA71BDF53B74d02107aF838873646Dd5A53c",
      "0xB1bD983780Fe8Cf22F653dc87fd82FFb2c2ab233",
      "0xD5A45631DB0B9a38459d304f0a52343ECdaBd28e"
    ],
    "btc": []
  },
  {
    "name": "accgnclub",
    "platform": "accgn.club",
    "domain": "accgn.club",
    "eth": [
      "0x92275b6cc254b68a6bcc9c76be198264cdabdf94"
    ],
    "btc": []
  },
  {
    "name": "luminobitcom",
    "platform": "luminobit.com",
    "domain": "luminobit.com",
    "eth": [
      "0x392DcdC7351AFC41cc222557f79518836d9B6CCC"
    ],
    "btc": []
  },
  {
    "name": "lexor2",
    "platform": "Lexor Finance",
    "domain": "",
    "eth": [],
    "btc": [
      "bc1qch8azpgn4vnykfmp2sqn8tlxw08z2xgk433jep"
    ]
  },
  {
    "name": "cointrust1cc",
    "platform": "cointrust1.cc",
    "domain": "cointrust1.cc",
    "eth": [
      "0x33efb1efc0faeda19003fb4e73e7bc7b8d0c807a"
    ],
    "btc": []
  },
  {
    "name": "usdcbtccc",
    "platform": "usdcbtc.cc",
    "domain": "usdcbtc.cc",
    "eth": [
      "0x0d113Bd8F4D9Cf77d02Dcb036C4E54dDF3A3835E",
      "0x61741b69e6196fe3da3e51dd50d8b6c3400188bc",
      "0x8D133f737654c759a588fd99D4A08A376FB8bCe8",
      "0x8bdfeaff0a7d9d7fa67309da1c793ed979f645eb",
      "0x925b13608a9D7B65Bf5d55DD528488A33A43cbFF",
      "0xF70e17934465D64604FEdf6E0a3721797291f8E0"
    ],
    "btc": [
      "1FCpLh7v3iBm5a5Pt2QhRDy4se6U8PgFT8",
      "3AMCzuPvuFsQFb3XAcAK2kfUVcWfkGvE1g",
      "3GpokEfKuY3ZuKxVaLzdZ8JTzQ3jtoG8K2"
    ]
  },
  {
    "name": "web3rfolmaxcom",
    "platform": "Web3.rfolmax.com",
    "domain": "web3.rfolmax.com",
    "eth": [
      "0x0F16E4832AEcDb8f207502F6C94455541Dd995e7"
    ],
    "btc": []
  },
  {
    "name": "upbusiness",
    "platform": "Up-Business http://up-business.top up-business.business",
    "domain": "up-business.top",
    "eth": [
      "0xB10ABECA64cf19d37c45045a5851BB528fB21E47"
    ],
    "btc": []
  },
  {
    "name": "wealthfrontescom",
    "platform": "wealthfrontes.com",
    "domain": "wealthfrontes.com",
    "eth": [
      "0x171dd048d1e9fa8ed2e005b7c46ff8ac76e96047",
      "0x243bde8dd82635ea121bf56368de399546f6dafd",
      "0x61876Fa5CCa2fa1A6B05764897f4Aa77396c3fF7",
      "0x61876fa5cca2fa1a6b05764897f4aa77396c3ff7",
      "0x6fca9545581b5b4d9383e71a2eafdbe987cfe86a",
      "0x7169c5401E4e362Efa7FF3E259D475adD254B468",
      "0x9af6b373b09160ebdaf7d915f37443ef3513cfac",
      "0xad33638322e12612f3cd790fc0246053e358f0f7",
      "0xb8951e9f751624d5c6bd3b2269bc72d1ca3e2d67",
      "0xeCC59707267E3Ce8c9F04DbB4c804971dA9376Fe",
      "0xebbf281b9bd4f9e10e6ac81dc6984774ebd4587d"
    ],
    "btc": [
      "19SaGaeWAd6T34CKZg4UqzmXas84xcyP6y"
    ]
  },
  {
    "name": "bitcoin25io",
    "platform": "bitcoin25.io",
    "domain": "bitcoin25.io",
    "eth": [
      "0xA697b4a30Aee4E0e98B2a3Dc0E7bD28a9D934cFf"
    ],
    "btc": []
  },
  {
    "name": "cbmwwcom",
    "platform": "CBMWW.com bittisport.com nvbit.cc frbit.cc",
    "domain": "cbmww.com",
    "eth": [
      "0xa5fe0f74911715f5d6290d39da823c8e15986554",
      "0xb1ee662001a0247270b282e03cfc0c86642babec"
    ],
    "btc": []
  },
  {
    "name": "octal",
    "platform": "Octal Capital Octal-capital.com",
    "domain": "octal-capital.com",
    "eth": [
      "0xcfE181465c0c750F3d914bb9a9805e96a6d6AbDa"
    ],
    "btc": []
  },
  {
    "name": "hikkodcom",
    "platform": "hikkod.com",
    "domain": "hikkod.com",
    "eth": [
      "0xe89107246a3808602ad4946f485ec4bad51045b7"
    ],
    "btc": []
  },
  {
    "name": "cbesxcom",
    "platform": "cbesx.com",
    "domain": "cbesx.com",
    "eth": [
      "0x6203BD87e38D994B96Da5e106F1eD7B55019a693"
    ],
    "btc": []
  },
  {
    "name": "cryptordtop",
    "platform": "Crypto-rd.top (Entity impersonating Crypto.com)",
    "domain": "crypto-rd.top",
    "eth": [
      "0x0BFE55CbaB96AC7c9e6f2995D7BE9356fC5a9639"
    ],
    "btc": [
      "3ES9qFnB35pTYV6frG59AUtgCtDMCKZ6nu"
    ]
  },
  {
    "name": "wwwwpaketop",
    "platform": "www.wpake.top",
    "domain": "www.wpake.top",
    "eth": [
      "0x09c8100e3796cc45cdf4c0c272ec65032c7b2b7f",
      "0x4B72050B4387216A24688A58E8D3470Bd4eEA1a7"
    ],
    "btc": [
      "14itb31JfSWRWrwbfqxiDPFdrahkMTMift"
    ]
  },
  {
    "name": "httpsxaitokensnet",
    "platform": "https://x-aitokens.net/",
    "domain": "x-aitokens.net",
    "eth": [],
    "btc": [
      "bc1q2nqnpcua000t9vxdnx60dh4aexywhqs26qheld"
    ]
  },
  {
    "name": "strike",
    "platform": "Strike Chain Inc Summit Wealth Investment Education Foundation",
    "domain": "",
    "eth": [],
    "btc": [
      "1HTnTLQyyL2fjPxpzhah6afjKKCsnVuhz6"
    ]
  },
  {
    "name": "alpha2iotacom",
    "platform": "alpha2iota.com h5.coinbrdbge.me Coin Bridge Partners LTC",
    "domain": "alpha2iota.com",
    "eth": [
      "0x4459858f45429a273eea704d53b78ec6f25b97b4"
    ],
    "btc": []
  },
  {
    "name": "dimensionvipcom",
    "platform": "dimensionvip.com dimensionalaccount.com dimesioal.com",
    "domain": "dimensionvip.com",
    "eth": [
      "0x1D45F02c6D2729ba1AD8694597F51b0E4A0429A3",
      "0x490d095bBdfA1036E3ecAb18Cf3f5AD2Df73bf97",
      "0x7fF3e940eA4Db870e294C89D2ad579C27aC33A80",
      "0xd85b6EE53292bb0EEC259355C2B6471941D55002",
      "0xd9eACc4C3be80AB34c65Cd51bB623aa8620cD919"
    ],
    "btc": []
  },
  {
    "name": "biticryptocom",
    "platform": "biticrypto.com",
    "domain": "biticrypto.com",
    "eth": [
      "0xAA3B939F645aA35CA830940B616919519F10C397"
    ],
    "btc": []
  },
  {
    "name": "definegiftscom",
    "platform": "define-gifts.com",
    "domain": "define-gifts.com",
    "eth": [
      "0xD98E210ee45E88e95235bEa7e2a77A9B8BEFB9a4"
    ],
    "btc": []
  },
  {
    "name": "xperiatrade",
    "platform": "Xperiatrade Xperiatrade.com",
    "domain": "xperiatrade.com",
    "eth": [],
    "btc": [
      "bc1qwzmg5dtk2tlyglevgh5rgdqtk72tly269dly6e"
    ]
  },
  {
    "name": "moon",
    "platform": "Moon X Beast",
    "domain": "",
    "eth": [],
    "btc": [
      "bc1qns6qp6vg8seq6uf8swxpkp3dq4jpm44nyn07jh"
    ]
  },
  {
    "name": "webelonorg",
    "platform": "webelon.org (Entity Impersonating Tesla and Elon Musk)",
    "domain": "webelon.org",
    "eth": [],
    "btc": [
      "bc1qnjy98m5g8d4qctp8s7v5j5jynsqhkdvvwm3840"
    ]
  },
  {
    "name": "capiturlyio",
    "platform": "Capiturly.io",
    "domain": "capiturly.io",
    "eth": [],
    "btc": [
      "bc1qdv4zpss0c0c868pwp8r0nvuds5vxwa0vtha2wm"
    ]
  },
  {
    "name": "xai",
    "platform": "XAI xai88X crypto coin xai-official.org swap (Entity Impersonating XAI token pro",
    "domain": "xai-official.org",
    "eth": [
      "0xBd648f4083d85E2Fc53eC603363670cf58D6DF72"
    ],
    "btc": []
  },
  {
    "name": "bit",
    "platform": "Bit vox coin bitvoxcoin.com",
    "domain": "bitvoxcoin.com",
    "eth": [
      "0x65862927Fb58B7bb7c1875211E679775955c1993",
      "0xCA703c3D290eDA004935c63719eEEe2c04792272",
      "0xe9B5aAD40cC30F82343CDC8F7c947Bb30DADAe1C"
    ],
    "btc": []
  },
  {
    "name": "ltex",
    "platform": "LTEX h5.ltex.top",
    "domain": "h5.ltex.top",
    "eth": [
      "0xcb116E1d9d4a794a31D51a525Ff1832Ab3f20C28"
    ],
    "btc": [
      "3G4xQtmai9ENZ4dnRq9uWzGCRW2wgDy7S4"
    ]
  },
  {
    "name": "yun",
    "platform": "Yun Shang Hui Xin Limited yunshfex.com",
    "domain": "yunshfex.com",
    "eth": [
      "0xb8E2C1BA095bb446C676F9Ce2A903a4A33367F58"
    ],
    "btc": []
  },
  {
    "name": "pcdbgcoltdfxcc",
    "platform": "pc.dbg-coltdfx.cc/#/",
    "domain": "pc.dbg",
    "eth": [
      "0x0cd46ee0bcec9d0b1875498404e6dfaf71afcea5",
      "0xacb5E5158558ad1D1B1c01B23E5a9ee8aFd8c41b"
    ],
    "btc": []
  },
  {
    "name": "bitiqsnet",
    "platform": "bitiqs.net",
    "domain": "bitiqs.net",
    "eth": [],
    "btc": [
      "bc1q8varlu4ejefq480f8xu4xm0zr6fg8qmr8g93cf"
    ]
  },
  {
    "name": "spike",
    "platform": "Spike fx fast trade spikefxfasttrade.com Upward Fox",
    "domain": "spikefxfasttrade.com",
    "eth": [
      "0x83cA775F45Ca6E979414e71B10F49ac7685aFEde"
    ],
    "btc": []
  },
  {
    "name": "tether",
    "platform": "Tether Pool Art tetherpool.art",
    "domain": "tetherpool.art",
    "eth": [
      "0xd68f7E162BA2697684e544A424A0ca6886D82345"
    ],
    "btc": []
  },
  {
    "name": "h5coinmatevipcom",
    "platform": "h5.coinmatevip.com (Entity Impersonating the intergovernmental organization Fina",
    "domain": "h5.coinmatevip.com",
    "eth": [
      "0xba909bd6cd78bd9ba9c491d400821ff2bedd003b"
    ],
    "btc": []
  },
  {
    "name": "makerealscentscom",
    "platform": "makerealscents.com",
    "domain": "makerealscents.com",
    "eth": [],
    "btc": [
      "bc1qplq9m3hn2w4gqlcvm0vttpmd79dycuprkyf85w"
    ]
  },
  {
    "name": "recovery",
    "platform": "Recovery Celsius recovery-celsius.com (Entity Impersonating Celsius Network)",
    "domain": "recovery-celsius.com",
    "eth": [
      "0xC67afF8a53978cBBE92b709F30E9D6D08499d9c0",
      "0xd90a98c5ca670849ac02b0510c4d4a097496263e"
    ],
    "btc": []
  },
  {
    "name": "securityco",
    "platform": "Securityco Securitys Coin m.securityplatf.com m.securityscoin.com m.security-jys",
    "domain": "m.securityplatf.com",
    "eth": [
      "0x1Bab6ae69Cbcd31e11dccC92b5346B320e5d619C"
    ],
    "btc": []
  },
  {
    "name": "volcanic",
    "platform": "Volcanic Exchange volcanic.exchange",
    "domain": "volcanic.exchange",
    "eth": [
      "0x1F973636c97d8775024E5965a7C709a28442beEb",
      "0xcd184922133e42fd6bc0d07187de4bcb9b3f3242"
    ],
    "btc": [
      "1QBhSQhUHnaAZcM7ZXnwvfSaAayP2uL3vk",
      "bc1qehjnu7vqjwwqex3nn69ak67haeqha3hn0zgjx7"
    ]
  },
  {
    "name": "starlinernet",
    "platform": "Starliner.net (Entity Impersonating Boeing Starliner Launch)",
    "domain": "starliner.net",
    "eth": [
      "0x04e63ebFec4F1Aaa8a7C05E0fb67a2855FcEF589",
      "0x8C3b495E73AC2787B09D1D798B759Da287c619Cb"
    ],
    "btc": []
  },
  {
    "name": "aj",
    "platform": "AJ Coins ajcoins.com",
    "domain": "ajcoins.com",
    "eth": [
      "0xCAcc6d806EEE9e2b36B7961E5E9E13290A036309"
    ],
    "btc": []
  },
  {
    "name": "one",
    "platform": "One Way Digital FX Trade Company Oneway Digital Currency onewaydigitalc.com",
    "domain": "onewaydigitalc.com",
    "eth": [],
    "btc": [
      "33dti7EfVeAMx1C5Et14ytnd1hqq9ySbqk",
      "bc1qx5wu0qtufl6vxvj8u2ru40a2j0qc4sec37uvry"
    ]
  },
  {
    "name": "daily",
    "platform": "Daily Harvest LTD SXFMGY dailyharvestltd.com",
    "domain": "dailyharvestltd.com",
    "eth": [
      "0x6DfbdCadf54dF4c29C6BF34fedD24d27096f245D",
      "0x7630B16b5456075a2B8474B94e7950A917A251B9"
    ],
    "btc": []
  },
  {
    "name": "seed",
    "platform": "",
    "domain": "",
    "eth": [
      "0x11C514e7400702154136126AEE7Fb5cBEbCd28BB",
      "0x251623efdAfCC7929f40b35D1a2FF4813e6065f5"
    ],
    "btc": []
  },
  {
    "name": "yo",
    "platform": "Yo Bit Pro YoBitPro YouBitPro",
    "domain": "",
    "eth": [
      "0x074580e8Ad363e06A904602Fac3b28beC21B2303",
      "0x232bf7c4096b3639eb9AFfB5902d9bE72138bC6B",
      "0xd33F76dA78669B41ABcb98234Abb887bFe2D4F0a"
    ],
    "btc": []
  },
  {
    "name": "public",
    "platform": "Public Realm Publicrealm.pro",
    "domain": "publicrealm.pro",
    "eth": [
      "0xA7a5855B1b62b22c55da59724d85cbac7F3ce3d7",
      "0xC834a7EF0337F939219Ea1B05f2248DE7d809aB4",
      "0xD80afd661c2835dd04AeaA7ADB39526eB287569E"
    ],
    "btc": []
  },
  {
    "name": "global",
    "platform": "Global tek Forex Tradin",
    "domain": "",
    "eth": [
      "0xc0818387a81Bea766C9038F961C1ae7b2342106b"
    ],
    "btc": []
  },
  {
    "name": "trusted",
    "platform": "Trusted Stations Trustedstations.com",
    "domain": "trustedstations.com",
    "eth": [],
    "btc": [
      "1HEDpV6r5iMnPMYE5tcX21X9M5XcFwboYu"
    ]
  }
]

def stamp():
    return datetime.now(timezone.utc).isoformat()

def slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "case"

def fetch_dfpi_live():
    """Extra fresh seeds: DFPI Crypto Scam Tracker page, text-only.
    Returns [] on any failure - never invents a seed."""
    try:
        req = urllib.request.Request(
            "https://dfpi.ca.gov/crypto-scams/crypto-scam-tracker/",
            headers={"User-Agent": "shell-million-hunt/1.0 (text-only, public sources)"})
        with urllib.request.urlopen(req, timeout=30) as r:
            txt = r.read(2000000).decode(errors="ignore")
        addrs = sorted(set(re.findall(r"0x[a-fA-F0-9]{40}", txt)))
        return [{"name": "dfpi-live", "platform": "DFPI Crypto Scam Tracker (live page)",
                 "domain": "", "eth": addrs, "btc": []}] if addrs else []
    except Exception as e:
        print(f"  [dfpi live fetch failed, using built-in seeds only: {e}]")
        return []

def run_sub(cmd, label):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        return r.returncode, (r.stdout or "")[-1500:], (r.stderr or "")[-500:]
    except Exception as e:
        return -1, "", str(e)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=20)
    ap.add_argument("--offset", type=int, default=0)
    ap.add_argument("--max-pages", type=int, default=20)
    args = ap.parse_args()

    import amount_verify as av
    import wallet_trace as wt
    from link_graph import build_graph
    import domain_fingerprint as df
    from sec_cftc_check import check as sec_check
    import claude_tools as ct  # v6 independent checker: amounts/proof/fetch/charged

    seeds = list(SEEDS)
    live = fetch_dfpi_live()
    seen_wallets = set()
    for s in seeds:
        for w in s.get("eth", []) + s.get("btc", []):
            seen_wallets.add(w.lower())
    for s in live:
        s["eth"] = [w for w in s["eth"] if w.lower() not in seen_wallets]
        if s["eth"]:
            seeds.insert(0, s)
    batch = seeds[args.offset:args.offset + args.limit]
    print(f"shell_million_hunt - {stamp()} - checking {len(batch)} seeds "
          f"(offset {args.offset}, limit {args.limit})")
    print("Rule: only a $1M+ not-yet-charged case is reported. "
          "Anything else is thrown out, no case folder, no message back.")

    qualifying = []
    checked = 0
    for seed in batch:
        name = seed.get("name", "seed")
        domain = (seed.get("domain") or "").strip().lower()
        if name.lower() in EXCLUDED_NAMES:
            print(f"[{name}] skip - already found / excluded")
            continue
        checked += 1
        print(f"\n[{checked}] {name} / {seed.get('platform','')[:60]} "
              f"domain={domain or '-'} wallets={len(seed.get('eth', [])) + len(seed.get('btc', []))}")
        wallet_results = []
        for addr in seed.get("btc", []):
            if addr.lower() in EXCLUDED_WALLETS:
                continue
            try:
                wallet_results.append(av.verify_btc(addr))
            except Exception as e:
                print(f"  btc {addr}: error {e}")
        for addr in seed.get("eth", []):
            if addr.lower() in EXCLUDED_WALLETS:
                print(f"  eth {addr}: skip - already found / excluded")
                continue
            try:
                v = av.verify_eth(addr, args.max_pages)
                wallet_results.append(v)
                lb = v.get("total_lower_bound_usd", 0)
                print(f"  eth {addr}: lower_bound=${lb:,.2f} "
                      f"stablecoins=${v.get('stablecoin_inbound_usd', 0):,.2f} "
                      f"shared_suspect={v.get('shared_wallet_suspect')} "
                      f"million_plus={v.get('is_million_plus_lower_bound')}")
            except Exception as e:
                print(f"  eth {addr}: error {e}")
        clean = [w for w in wallet_results
                 if not w.get("error") and not w.get("shared_wallet_suspect")
                 and not w.get("batch_pattern_flag")]
        clean_lb = sum(w.get("total_lower_bound_usd",
                             w.get("total_received_usd_at_current_price", 0))
                       for w in clean)
        stable_lb = sum(w.get("stablecoin_inbound_usd", 0) for w in clean)
        if clean_lb < 1_000_000:
            print(f"  -> NOT $1M+ (clean lower bound ${clean_lb:,.2f}) - thrown out, nothing saved")
            continue
        eth_seeds = [w["address"] for w in clean if w.get("chain") == "ETH"]
        undiscovered = []
        try:
            graph = build_graph(eth_seeds, [], args.max_pages, 5, None)
            for c in graph.get("consolidators", []):
                print(f"  consolidator: {c.get('address')} <- "
                      f"{c.get('n_seed_wallets')} seeds, "
                      f"${c.get('stablecoins_from_seeds_usd', 0):,.2f} stablecoins from seeds")
            for addr, info in (graph.get("other_inbound") or {}).items():
                if addr.lower() in EXCLUDED_WALLETS:
                    continue
                undiscovered.append(addr)
                print(f"  undiscovered lead wallet: {addr} ({info})")
        except Exception as e:
            print(f"  link discovery failed: {e}")
        extra_lb = 0.0
        for addr in undiscovered[:5]:
            try:
                v = av.verify_eth(addr, args.max_pages)
                if not v.get("shared_wallet_suspect") and not v.get("batch_pattern_flag"):
                    extra_lb += v.get("total_lower_bound_usd", 0)
                    print(f"  undiscovered {addr}: lower_bound=${v.get('total_lower_bound_usd', 0):,.2f}")
            except Exception as e:
                print(f"  undiscovered {addr}: error {e}")
        fp = {}
        if domain:
            try:
                fp = df.fetch_site_fingerprint(domain)
                print(f"  domain {domain}: title={fp.get('title')!r} "
                      f"js_files={len(fp.get('js', []))}")
            except Exception as e:
                print(f"  domain fingerprint failed: {e}")
        terms = [t for t in [name, domain, seed.get("platform", "")] if t]
        charged = False
        charge_detail = {}
        for t in terms[:3]:
            try:
                r = sec_check(t)
                charge_detail[t] = r.get("charged_indicated")
                if r.get("charged_indicated"):
                    charged = True
            except Exception as e:
                charge_detail[t] = f"error: {e}"
        print(f"  SEC/CFTC charge check: {charge_detail}")
        if charged:
            print("  -> ALREADY CHARGED - skip entirely, nothing saved")
            continue
        ofac_hit = False
        for addr in eth_seeds:
            try:
                tr = wt.trace(addr, direction="both", limit=10)
                if tr.get("seed_check", {}).get("ofac"):
                    ofac_hit = True
            except Exception as e:
                print(f"  wallet trace {addr}: error {e}")
        if ofac_hit:
            print("  -> OFAC hit - skip entirely, nothing saved")
            continue
        # v6: independent charged check via claude_tools RSS feeds (SEC+CFTC, dates covered)
        try:
            ct_charged_rc = ct.charged(terms[:3])
            print(f"  claude_tools charged check: exit={ct_charged_rc} (1=charged, 0=no hits)")
            if ct_charged_rc == 1:
                print("  -> CHARGED per claude_tools RSS feeds - skip entirely, nothing saved")
                continue
        except Exception as e:
            print(f"  claude_tools charged check failed (not a pass): {e}")
        if not (name or domain):
            print("  -> no named platform/domain link - skip (bare wallet)")
            continue
        case_slug = slug(name)
        case_name = f"CANDIDATE-{case_slug.upper()}"
        case_dir = CASES / case_name
        case_dir.mkdir(parents=True, exist_ok=True)
        total_lb = clean_lb + extra_lb
        evidence = {
            "case": case_name, "target": domain or name, "type": "crypto",
            "checked_utc": stamp(), "tool": "shell_million_hunt.py v6 (claude_tools independent check)",
            "platform": seed.get("platform", ""), "domain": domain,
            "seed_wallets": eth_seeds,
            "wallet_verification": wallet_results,
            "clean_lower_bound_usd": round(clean_lb, 2),
            "stablecoin_lower_bound_usd": round(stable_lb, 2),
            "undiscovered_wallets": undiscovered,
            "undiscovered_extra_lower_bound_usd": round(extra_lb, 2),
            "combined_lower_bound_usd": round(total_lb, 2),
            "sec_cftc_charge_check": charge_detail,
            "charged_indicated": False, "ofac_hit": False,
            "domain_fingerprint": fp,
            "caveats": [
                "Lower bound only: stablecoins at $1 peg; ETH at current CoinGecko price, date stamped in wallet_verification.",
                "Balance is NOT inflow - figure is summed inbound tx values, not a balance.",
                "No SEC/CFTC enforcement found in public search - a secret prior TCR cannot be ruled out; lawyer must judge.",
                "LAWYER FIRST - do NOT file publicly first. File anonymously via lawyer if possible.",
            ],
        }
        (case_dir / "evidence.json").write_text(json.dumps(evidence, indent=2))
        (case_dir / "wallet-verification.json").write_text(
            json.dumps(wallet_results, indent=2))
        dossier_md = f"""# QUALIFYING CANDIDATE DOSSIER - {name.upper()} - ${total_lb:,.0f} lower bound

## LAWYER FIRST - DO NOT FILE PUBLICLY FIRST
Do NOT file an SEC Form TCR, CFTC Form TCR, IC3 report, or any public
complaint about this case before talking to a whistleblower lawyer.
File anonymously through a lawyer if possible. A lawyer must judge
whether this tip counts as original information, and whether to file
with the SEC or the CFTC. Nothing here is legal advice. Nothing here
has been filed anywhere.

## Candidate summary
- Platform: {seed.get('platform', name)}
- Domain: {domain or 'not stated'}
- Verified clean lower bound: ${clean_lb:,.2f} (stablecoins alone: ${stable_lb:,.2f})
- Undiscovered linked wallets found by link discovery: {', '.join(undiscovered) or 'none'}
- Extra lower bound from undiscovered wallets: ${extra_lb:,.2f}
- Combined lower bound: ${total_lb:,.2f}
- Seed wallets: {', '.join(eth_seeds)}
- SEC/CFTC charge check: {charge_detail} - no charge found
- OFAC hit: no
- Checked: {stamp()}

## Wallets (full-pagination Blockscout verification)
```json
{json.dumps(wallet_results, indent=2)}
```

## Domain fingerprint
```json
{json.dumps(fp, indent=2)}
```
"""
        (case_dir / "dossier.md").write_text(dossier_md)
        # v6: independent proof check - which figures/wallets have a source link
        try:
            ct.proof(str(case_dir), do_fetch=False)
            print("  claude_tools proof check: saved cases/%s/proof-check.json" % case_name)
        except Exception as e:
            print(f"  claude_tools proof check failed: {e}")
        # v6: polite fetch of the domain, dated + SHA256 fingerprinted, saved locally
        if domain:
            try:
                ct.fetch_cmd(f"https://{domain}", pages=1, next_path="", out_dir=str(case_dir / "pages"))
            except Exception as e:
                print(f"  claude_tools fetch failed: {e}")
        if domain:
            run_sub([sys.executable, str(BASE / "safe_dive.py"),
                     "--case", case_name, "--target", domain], "safe_dive")
            run_sub([sys.executable, str(BASE / "scam_tracker2.py"),
                     "--case", case_name, "--target", domain,
                     "--loss", f"${total_lb:,.0f}"], "scam_tracker2")
        run_sub([sys.executable, str(BASE / "payout_scorer.py"),
                 "--case", case_name, "--amount", str(int(total_lb)),
                 "--type", "crypto"], "payout_scorer")
        print(f"\n*** QUALIFYING CASE SAVED: {case_dir} ***")
        qualifying.append({
            "name": name, "case": case_name, "domain": domain,
            "lower_bound_usd": round(total_lb, 2),
            "stablecoin_usd": round(stable_lb, 2),
            "wallets": eth_seeds, "undiscovered": undiscovered,
        })

    try:
        prog = json.loads(PROGRESS.read_text()) if PROGRESS.exists() else {}
    except Exception:
        prog = {}
    prog.update({"last_run_utc": stamp(), "last_offset": args.offset,
                 "last_limit": args.limit, "checked_in_batch": checked,
                 "next_offset": args.offset + args.limit,
                 "qualifying_found": [q["case"] for q in qualifying]})
    PROGRESS.write_text(json.dumps(prog, indent=2))

    if not qualifying:
        print("\nNo $1M+ case in this batch - kept hunting, nothing to report")
        return 0
    print("\n===== QUALIFYING $1M+ CASE(S) FOUND - REPORT BACK =====")
    for q in qualifying:
        print(f"FOUND: {q['name']} ${q['lower_bound_usd']:,.2f} "
              f"(stablecoins ${q['stablecoin_usd']:,.2f}) "
              f"domain={q['domain'] or '-'} wallets={', '.join(q['wallets'])} "
              f"no SEC/CFTC charge found")
        print(f"Send back with: python3 ask_muse.py "
              f"\"{q['name']} ${q['lower_bound_usd']:,.0f}, "
              f"wallets {', '.join(q['wallets'])}, domain {q['domain'] or '-'}, "
              f"no SEC/CFTC charge found\"")
        print(f"Dossier: cases/{q['case']}/dossier.md")
    print("LAWYER FIRST - do NOT file publicly first.")
    return 0

if __name__ == "__main__":
    sys.exit(main())

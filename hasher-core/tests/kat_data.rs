//! Verbatim KAT vectors ported from `HASHER/tests/test_hashes.cpp`.
//! Field semantics == C `hasher_params`: empty slice = NULL/0 in C, `output_size`
//! 0 = "use registry default", `pbs` = `parallel_block_size`, `kiter` = `kdf_iterations`.
#![allow(dead_code)]

pub const ABC: &[u8] = b"abc";
pub const EMPTY: &[u8] = b"";
pub const PASSWORD: &[u8] = b"password";
pub const X4: &[u8] = &[0, 1, 2, 3];
pub const ZERO137: &[u8] = &[0u8; 137];
pub const KEY16: &[u8] = b"0123456789abcdef";
pub const KEY3: &[u8] = b"key";
pub const KEY32: &[u8] = &[
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51,
    0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
];
pub const CUSTOM_SIG: &[u8] = b"Email Signature";
pub const TAG: &[u8] = b"My Tagged Application";
pub const CUSTOM6: &[u8] = b"custom";
pub const SALT4: &[u8] = b"salt";
pub const SALT8: &[u8] = b"saltsalt";
pub const P24: &[u8] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
    0x26, 0x27,
];

#[derive(Clone, Copy)]
pub struct Kat {
    pub name: &'static str,
    pub input: &'static [u8],
    pub key: &'static [u8],
    pub function_name: &'static [u8],
    pub customization: &'static [u8],
    pub salt: &'static [u8],
    pub output_size: usize,
    pub pbs: usize,
    pub kiter: u64,
    pub hex: &'static str,
}

const fn k(name: &'static str, input: &'static [u8], hex: &'static str) -> Kat {
    Kat { name, input, key: EMPTY, function_name: EMPTY, customization: EMPTY, salt: EMPTY, output_size: 0, pbs: 0, kiter: 0, hex }
}

pub const KATS: &[Kat] = &[
    // test_hashes.cpp:73-102 — "abc" digests (params empty → registry defaults)
    Kat { name: "sha1", input: ABC, hex: "a9993e364706816aba3e25717850c26c9cd0d89d", ..k("", ABC, "") },
    k("sha224", ABC, "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"),
    k("sha256", ABC, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    k("sha384", ABC, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
    k("sha512", ABC, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    k("sha512/224", ABC, "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa"),
    k("sha512/256", ABC, "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23"),
    k("sha3-224", ABC, "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf"),
    k("sha3-256", ABC, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
    k("sha3-384", ABC, "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"),
    k("sha3-512", ABC, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
    k("keccak-224", ABC, "c30411768506ebe1c2871b1ee2e87d38df342317300a9b97a95ec6a8"),
    k("keccak-256", ABC, "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
    k("keccak-384", ABC, "f7df1165f033337be098e7d288ad6a2f74409d7a60b49c36642218de161b1f99f8c681e4afaf31a34db29fb763e3c28e"),
    k("keccak-512", ABC, "18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96"),
    k("md2", ABC, "da853b0d3f88d99b30283a69e6ded6bb"),
    k("md4", ABC, "a448017aaf21d8525fc10ae87aa6729d"),
    k("md5", ABC, "900150983cd24fb0d6963f7d28e17f72"),
    k("rmd-128", ABC, "c14a12199c66e4ba84636b0f69144c77"),
    k("rmd-160", ABC, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
    k("rmd-256", ABC, "afbd6e228b9d8cbbcef5ca2d03e6dba10ac0bc7dcbe4680e1e42d2e975459b65"),
    k("rmd-320", ABC, "de4c01b3054f8930a79d09ae738e92301e5a17085beffdc1b8d116713e74f82fa942d64cdbc4682d"),
    k("blake2b", ABC, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"),
    k("blake2s", ABC, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"),
    k("blake3", ABC, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"),
    k("shake128", ABC, "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"),
    k("shake256", ABC, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"),
    k("sm3", ABC, "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"),
    k("xxh128", ABC, "06b05ab6733a618578af5f94892f3950"),
    k("xxh128", EMPTY, "99aa06d3014798d86001c324468d497f"),
    // cSHAKE with customization "Email Signature", input {0,1,2,3}
    Kat { name: "cshake128", input: X4, customization: CUSTOM_SIG, output_size: 32, hex: "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5", ..k("", X4, "") },
    Kat { name: "cshake256", input: X4, customization: CUSTOM_SIG, output_size: 64, hex: "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd164020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c", ..k("", X4, "") },
    // KMAC with 32-byte key {0x40..0x60), input {0,1,2,3}
    Kat { name: "kmac128", input: X4, key: KEY32, output_size: 32, hex: "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e", ..k("", X4, "") },
    Kat { name: "kmacxof128", input: X4, key: KEY32, output_size: 32, hex: "cd83740bbd92ccc8cf032b1481a0f4460e7ca9dd12b08a0c4031178bacd6ec35", ..k("", X4, "") },
    Kat { name: "kmac256", input: X4, key: KEY32, customization: TAG, output_size: 64, hex: "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd", ..k("", X4, "") },
    Kat { name: "kmacxof256", input: X4, key: KEY32, customization: TAG, output_size: 64, hex: "1755133f1534752aad0748f2c706fb5c784512cab835cd15676b16c0c6647fa96faa7af634a0bf8ff6df39374fa00fad9a39e322a7c92065a64eb1fb0801eb2b", ..k("", X4, "") },
    // KMAC "abc" with key "0123456789abcdef" + customization "custom"
    Kat { name: "kmac128", input: ABC, key: KEY16, customization: CUSTOM6, output_size: 32, hex: "d36173a4855dcab670d4aafb69f9d38b2a5f9899779753e41064497c0a6e2d58", ..k("", ABC, "") },
    // TupleHash / ParallelHash
    Kat { name: "tuplehash128", input: ABC, output_size: 32, hex: "873195cadfea6bc6a71cdd903da87afb49fd232d71db817c3abcad48ad8a7898", ..k("", ABC, "") },
    Kat { name: "parallelhash128", input: ABC, pbs: 8, output_size: 32, hex: "10e25248a5b5ef8cfbbcb0f9d14c7e1786d0a3a2304197fbd1351617dc7e74a8", ..k("", ABC, "") },
    Kat { name: "parallelhash128", input: P24, pbs: 8, output_size: 32, hex: "ba8dc1d1d979331d3f813603c67f72609ab5e44b94a0b8f9af46514454a2b4f5", ..k("", P24, "") },
    Kat { name: "parallelhashxof128", input: P24, pbs: 8, output_size: 32, hex: "fe47d661e49ffe5b7d999922c062356750caf552985b8e8ce6667f2727c3c8d3", ..k("", P24, "") },
    Kat { name: "parallelhash256", input: P24, pbs: 8, output_size: 64, hex: "bc1ef124da34495e948ead207dd9842235da432d2bbc54b4c110e64c451105531b7f2a3e0ce055c02805e7c2de1fb746af97a1dd01f43b824e31b87612410429", ..k("", P24, "") },
    Kat { name: "parallelhashxof256", input: P24, pbs: 8, output_size: 64, hex: "c10a052722614684144d28474850b410757e3cba87651ba167a5cbddff7f466675fbf84bcae7378ac444be681d729499afca667fb879348bfdda427863c82f1c", ..k("", P24, "") },
    // HMAC "abc" with key "key"
    Kat { name: "hmac-md5", input: ABC, key: KEY3, hex: "d2fe98063f876b03193afb49b4979591", ..k("", ABC, "") },
    Kat { name: "hmac-sha1", input: ABC, key: KEY3, hex: "4fd0b215276ef12f2b3e4c8ecac2811498b656fc", ..k("", ABC, "") },
    Kat { name: "hmac-sha224", input: ABC, key: KEY3, hex: "f524670b7e34f31467de0aa96593861cf65117d414fb2d86158d760e", ..k("", ABC, "") },
    Kat { name: "hmac-sha256", input: ABC, key: KEY3, hex: "9c196e32dc0175f86f4b1cb89289d6619de6bee699e4c378e68309ed97a1a6ab", ..k("", ABC, "") },
    Kat { name: "hmac-sha384", input: ABC, key: KEY3, hex: "30ddb9c8f347cffbfb44e519d814f074cf4047a55d6f563324f1c6a33920e5edfb2a34bac60bdc96cd33a95623d7d638", ..k("", ABC, "") },
    Kat { name: "hmac-sha512", input: ABC, key: KEY3, hex: "3926a207c8c42b0c41792cbd3e1a1aaaf5f7a25704f62dfc939c4987dd7ce060009c5bb1c2447355b3216f10b537e9afa7b64a4e5391b0d631172d07939e087a", ..k("", ABC, "") },
    Kat { name: "hmac-sha256", input: ABC, hex: "fd7adb152c05ef80dccf50a1fa4c05d5a3ec6da95575fc312ae7c5d091836351", ..k("", ABC, "") },
    // PBKDF1 chains (password/salt/kiter 2)
    Kat { name: "pbkdf-md5", input: PASSWORD, salt: SALT4, kiter: 2, hex: "5b6dad229782c6547d1b20d5668eb834", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf-sha1", input: PASSWORD, salt: SALT4, kiter: 2, hex: "47e97e39e2b32b15eb9278e53f7bfca57f8e6b2c", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf-sha224", input: PASSWORD, salt: SALT4, kiter: 2, hex: "a3a102fae8f409305769897a349cb538d742633c91b980d6615dfd03", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf-sha256", input: PASSWORD, salt: SALT4, kiter: 2, hex: "a6b9d96cc74d52749372886896349c07e2137fe8788b496d76f6d56e49a9bd52", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf-sha384", input: PASSWORD, salt: SALT4, kiter: 2, hex: "9f491e14c1c201ac0eb48928370b6efb9371d0a026b82becafa547399072d5ef2917fb46b3d9ee049ddc5fc53d8f1c43", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf-sha512", input: PASSWORD, salt: SALT4, kiter: 2, hex: "e79c79d0608a4b278ece52f6d0b59768a4f08bddc7708d23b7ac0e95a2fdcc2fb1c4638a2d15c30eb3b19ad23bd3539b91a74ff896897d0da1b6d8cd0b109470", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf-rmd160", input: PASSWORD, salt: SALT4, kiter: 2, hex: "ddf4eb0c202623aca8c40897cf4f987c0e1bbb85", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf-keccak256", input: PASSWORD, salt: SALT4, kiter: 2, hex: "3e182714af4c63d444a89cb71afcbc87aa4aa6898def19a1a5884499e0e93be3", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf-keccak512", input: PASSWORD, salt: SALT4, kiter: 2, hex: "0e81fff3a4cabbb7e24d12d4017b7d4850c4e8ee385e87b1ab6e041e20847174704e438f0d0d80f6f25f64c731fa9cfdd2d9b953127a87e52f939eb6a042da24", ..k("", PASSWORD, "") },
    // PBKDF2-direct chains
    Kat { name: "pbkdf2-md5", input: PASSWORD, salt: SALT4, kiter: 2, hex: "4750c1b18f304e41a55ba1ff157a62cefc3d5e1070d970dd943490a881f167cd", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-sha1", input: PASSWORD, salt: SALT4, kiter: 2, hex: "9daaf515c937a9ecf7952dd2d35b44d28305b8a80a5d2ae1115c7b4abb1bc602", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-sha224", input: PASSWORD, salt: SALT4, kiter: 2, hex: "20ec85d05aedaecd1033657c9c0cd65168639bc0c19375144061ab7982e31f02", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-sha256", input: PASSWORD, salt: SALT4, kiter: 2, hex: "eb81bb537eb16b0b73d0ad1ed9fb8727a6138a8c7c4b69496028e39d2ea0375a", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-sha384", input: PASSWORD, salt: SALT4, kiter: 2, hex: "826464287c69591594676ecee79a0c883117ae312a677d6a14f35176be6b5e3d", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-sha512", input: PASSWORD, salt: SALT4, kiter: 2, hex: "7568e7424be4bffd24a9ac11005b452029d8435b4290ae981568d36586080831", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-rmd160", input: PASSWORD, salt: SALT4, kiter: 2, hex: "cb55caf5448d5e6f1b8faa97cac6733e94667318257373aba293eecbed4340cd", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-keccak256", input: PASSWORD, salt: SALT4, kiter: 2, hex: "8532501f786cb3e232726005ecc2bc527e3f0191e56098eacd4681dcdaa844e9", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-keccak512", input: PASSWORD, salt: SALT4, kiter: 2, hex: "71053ad5225f13698250299abaca5c553a019b7c370683e9fa7716587cf0e1fc", ..k("", PASSWORD, "") },
    // PBKDF2-HMAC (password as key) salt "salt" kiter 2 output 32
    Kat { name: "pbkdf2-hmac-md5", input: PASSWORD, salt: SALT4, kiter: 2, output_size: 32, hex: "042407b552be345ad6eee2cf2f7ed01dd9662d8f0c6950eaec7124aa0c82279e", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-hmac-sha1", input: PASSWORD, salt: SALT4, kiter: 2, output_size: 32, hex: "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957cae93136266537a8d7bf4b76", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-hmac-sha224", input: PASSWORD, salt: SALT4, kiter: 2, output_size: 32, hex: "93200ffa96c5776d38fa10abdf8f5bfc0054b9718513df472d2331d2d1e66a3f", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-hmac-sha256", input: PASSWORD, salt: SALT4, kiter: 2, output_size: 32, hex: "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-hmac-sha384", input: PASSWORD, salt: SALT4, kiter: 2, output_size: 32, hex: "54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4", ..k("", PASSWORD, "") },
    Kat { name: "pbkdf2-hmac-sha512", input: PASSWORD, salt: SALT4, kiter: 2, output_size: 32, hex: "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c", ..k("", PASSWORD, "") },
    // PBKDF2-HMAC-SHA256, salt "salt", kiter default 1 (line 160-161)
    Kat { name: "pbkdf2-hmac-sha256", input: PASSWORD, salt: SALT4, output_size: 32, kiter: 0, hex: "5ec02b91a4b59c6f59dd5fbe4ca649ece4fa8568cdb8ba36cf41426e8805522b", ..k("", PASSWORD, "") },
    // EvpKDF (salt "saltsalt", iter 1, output 32)
    Kat { name: "evpkdf-md5", input: PASSWORD, salt: SALT8, output_size: 32, kiter: 1, hex: "fdbdf3419fff98bdb0241390f62a9db35f4aba29d77566377997314ebfc709f2", ..k("", PASSWORD, "") },
    Kat { name: "evpkdf-sha1", input: PASSWORD, salt: SALT8, output_size: 32, kiter: 1, hex: "cab86dd6261710891e8cb56ee3625691a75df344f0bff4c12cf3596fc00b39c7", ..k("", PASSWORD, "") },
    Kat { name: "evpkdf-sha224", input: PASSWORD, salt: SALT8, output_size: 32, kiter: 1, hex: "f251913e30ff7e49e9a805c713e3c7176f42b6d5d0b337662bfd9187c3099139", ..k("", PASSWORD, "") },
    Kat { name: "evpkdf-sha256", input: PASSWORD, salt: SALT8, output_size: 32, kiter: 1, hex: "0c8cde87480244c4d1bbd7401f70b7aebedf5a4453d01a7665db51aaf4d7dd72", ..k("", PASSWORD, "") },
    Kat { name: "evpkdf-sha384", input: PASSWORD, salt: SALT8, output_size: 32, kiter: 1, hex: "a03622583be880c4428d90e6af25ea7f826e670359d714e166d31f79e070da37", ..k("", PASSWORD, "") },
    Kat { name: "evpkdf-sha512", input: PASSWORD, salt: SALT8, output_size: 32, kiter: 1, hex: "f59c47563e18a26c2aa8589829c22313130bc7665b9587d744673828ca9b82f1", ..k("", PASSWORD, "") },
    Kat { name: "evpkdf-rmd160", input: PASSWORD, salt: SALT8, output_size: 32, kiter: 1, hex: "3438f2e8b1d4d639ce440b69a8d46ea33fbb95eb9d574713d87183513472535f", ..k("", PASSWORD, "") },
    Kat { name: "evpkdf-keccak256", input: PASSWORD, salt: SALT8, output_size: 32, kiter: 1, hex: "0b2b3ec7e67c16c207807b150471571c8d7eee985c8503f6a52249ee010cacb6", ..k("", PASSWORD, "") },
    Kat { name: "evpkdf-keccak512", input: PASSWORD, salt: SALT8, output_size: 32, kiter: 1, hex: "e5a1aa7293a456bb8092457a86d66fefc977ade939eaa37424a2bf5b177ffb0e", ..k("", PASSWORD, "") },
    // EvpKDF-md5 output 48 (line 172-173)
    Kat { name: "evpkdf-md5", input: PASSWORD, salt: SALT8, output_size: 48, kiter: 1, hex: "fdbdf3419fff98bdb0241390f62a9db35f4aba29d77566377997314ebfc709f20b5ca7b1081f94b1ac12e3c8ba87d05a", ..k("", PASSWORD, "") },
];

// ---- parity-suita parameters (check_prepared_hmac / check_prepared_sp800185) ----

/// key lengths for HMAC prepared-parity
pub const HMAC_KEY_LENS: &[usize] = &[0, 1, 64, 65, 128, 129, 1024];
/// message lengths for HMAC prepared-parity
pub const HMAC_MSG_LENS: &[usize] = &[0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 1024];
/// SP800-185 prepared-parity message lengths
pub const SP800_MSG_LENS: &[usize] = &[0, 1, 63, 64, 65, 135, 136, 137, 167, 168, 169, 1024];
/// cSHAKE==SHAKE sizes
pub const SHAKE_SIZES: &[usize] = &[1, 16, 31, 32, 33, 64, 127];

// ---- SM3 KAT (verbatim from test_sm3_ni.c) ----

/// zero-filled input of the given length → digest
pub const SM3_ZEROS: &[(usize, &str)] = &[
    (0, "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"),
    (1, "2daef60e7a0b8f5e024c81cd2ab3109f2b4f155cf83adeb2ae5532f74a157fdf"),
    (55, "2cdce3d697af3716a9b3cdf068b43e513846e17cc9fd427929aad70165f21dda"),
    (56, "87b81af2b2b22cbdf268e211d012d604892d3c948ff298d61d6c942eee847f86"),
    (63, "5241dc10cb3c700e46446943d27b971fefa7e88115f866d6f83d502ff1bc06c2"),
    (64, "46b58571be41685c253194d20ec7f82b659cc8c6b753f26d4e9ec85bc91c231e"),
    (65, "b1f76e2d1d41d6f1bb3b09c09b8219dafbad700df2482220c892be41445a22ff"),
    (1024, "62edd1c6c4542572f68a2a687af44e5cd809a5a72cacaa00b07b38581f23e515"),
];
/// "abcdabcd..." (64 bytes, i&3 over b"abcd")
pub const SM3_REPEAT64_HEX: &str = "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732";
/// random-input parity sweep: input[i] = (i*131+17) as u8, lengths 0..=1025 vs reference
pub fn sm3_repeat64() -> Vec<u8> {
    (0..64usize).map(|i| b"abcd"[i & 3]).collect()
}
pub fn sm3_random_input() -> Vec<u8> {
    (0..1025usize).map(|i| (i as u64 * 131 + 17) as u8).collect()
}

pub fn gen_key(i: usize) -> Vec<u8> {
    (0..i).map(|x| (x as u64 * 17 + 3) as u8).collect()
}
pub fn gen_msg(i: usize) -> Vec<u8> {
    (0..i).map(|x| (x as u64 * 29 + 7) as u8).collect()
}
pub fn gen_key64() -> Vec<u8> {
    (0..64u8).map(|x| x + 0x40).collect()
}
pub fn gen_msg1024() -> Vec<u8> {
    (0..1024usize).map(|x| (x as u64 * 31 + 9) as u8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kat_count_matches() {
        assert!(KATS.len() >= 80);
    }
}

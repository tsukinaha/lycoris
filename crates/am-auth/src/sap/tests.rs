//! Differential tests against the C++ reference (`sapdrv`) and a live
//! Apple SAP setup exchange.
//!
//! Expected values are outputs of the MIT C++ implementation in
//! `/tmp/apple-auth/src/sap/` for the fixed entropy below; the live test
//! is ignored because it needs network access to Apple.

use super::*;

fn unhex(value: &str) -> Vec<u8> {
    let value: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}

fn fixed_entropy() -> SapEntropy {
    let mut entropy = SapEntropy::from_bytes([0u8; 104], [0u8; 33], [0u8; 78]);
    for (index, byte) in entropy.initial.iter_mut().enumerate() {
        *byte = (0x20 + index) as u8;
    }
    for (index, byte) in entropy.profile.iter_mut().enumerate() {
        *byte = (0x60 + index) as u8;
    }
    for (index, byte) in entropy.certificate.iter_mut().enumerate() {
        *byte = (0x11 + index) as u8;
    }
    entropy
}

const CERTIFICATE_HEX: &str = concat!(
    "01020000041630820412308202faa00302010202011c300d06092a864886f70d01010505003062310b30090603550406",
    "1302555331133011060355040a130a4170706c6520496e632e31263024060355040b131d4170706c6520436572746966",
    "69636174696f6e20417574686f72697479311630140603550403130d4170706c6520526f6f74204341301e170d313130",
    "3132363139303133345a170d3139303132363139303133345a308185310b300906035504061302555331133011060355",
    "040a0c0a4170706c6520496e632e31263024060355040b0c1d4170706c652043657274696669636174696f6e20417574",
    "686f726974793139303706035504030c304170706c652053797374656d20496e746567726174696f6e20436572746966",
    "69636174696f6e20417574686f7269747930820122300d06092a864886f70d01010105000382010f003082010a028201",
    "0100dae00f9897cb5829862a0bb89e195a31c32d0e6a2c5201ee1d03fb824169cd5026367ab70c6f0e3903b8d41856a3",
    "08b23cc3fb3641e4d7c86760320b4e327d87f7fdcd53b01abafc1f6cc94507ad8238f3a87cc44ec2b156d93eb26d6d04",
    "411ac19a47c0ac157c2d7891ab07a265b17a83dd984b7740d8ee50ebc76b5808069757557d27f80ae6b515e7a793f9f1",
    "80e642793f16d3329d117641290a3109ef0f5bf8f3a7a9f7520dbbf82d74aca6491f1fce7b05a7853dbecfa2a7aa2385",
    "66fec516127e5be23177910209df7e7ee48ae0ec41ac172c04e0bc79a4897844068b3b4ba0bc84e2b082b532be041c03",
    "ed823e753714cf759f82316dcf091486d1270203010001a381ae3081ab300e0603551d0f0101ff040403020186300f06",
    "03551d130101ff040530030101ff301d0603551d0e04160414f0307363f2ef1daccce60932c1fa797ab1695068301f06",
    "03551d230418301680142bd06947947609fef46b8d2e40a6f7474d7f085e30360603551d1f042f302d302ba029a02786",
    "25687474703a2f2f7777772e6170706c652e636f6d2f6170706c6563612f726f6f742e63726c3010060a2a864886f763",
    "6406020404020500300d06092a864886f70d010105050003820101003d7b8fad1f0c228a9b4ba3cff82bb01f68e10cf7",
    "9c248316032dd3b2a8d043e8af3c9726c8add52cc44c55530149d0e2b4fbe6db72d198bbfc9bc84eb78fcc65867f44b9",
    "da272a4edfcbdfd37ddf4171f8b3c01da20a33b9ec2bc57372fbe1ca5d8e2f34f46bc44f0fc88aac0ffb6f256eb7ae8e",
    "c7e402b8204e5d564c4997b124747ec99393348c99d1a7c01cd3d4c2ae69eb9f9f57e268c7cad5c52282644158fe78d1",
    "cac1f9366a6b44f7b386727a644017319dbcac75f0fa3351e5bd016a583ff000ae995c0ac2c9e95e1c8702eca0085541",
    "2a9b8c64858e5003cde011afce7219eb52f3af92ad932e949dd6afffc026f1de94921cd9bc3d36cc55fa38db00000531",
    "3082052d30820415a00302010202084a743fd1933b6390300d06092a864886f70d0101050500308185310b3009060355",
    "04061302555331133011060355040a0c0a4170706c6520496e632e31263024060355040b0c1d4170706c652043657274",
    "696669636174696f6e20417574686f726974793139303706035504030c304170706c652053797374656d20496e746567",
    "726174696f6e2043657274696669636174696f6e20417574686f72697479301e170d3131303431343232313135355a17",
    "0d3134303431333232313135355a3069311d301b06035504030c1444524d20546563686e6f6c6f676965732041303131",
    "263024060355040b0c1d4170706c652043657274696669636174696f6e20417574686f7269747931133011060355040a",
    "0c0a4170706c6520496e632e310b300906035504061302555330820122300d06092a864886f70d01010105000382010f",
    "003082010a0282010100be2d91777206a9ccb6112c44ae60b7f8de3fcdd66f207a46896d3a58bf4cfafe0cf8a9c9154f",
    "a929f7f7571f1623d5004719fddf0e23c85d4dce607714dab06ba0e912e40b4a6b8eafd37faed94311b55f4f3656bd93",
    "d595996ba89889de6fdd49ad33e7ca37a5c26fedc68f4a292eac17c53ae96dfa208ab54e6abd9c22524e771c908fe642",
    "6656ba361be305e08331408e32457ccd4eeab4b23020bd2d1065f5c2088251d60e96334f5358f548c1de5abba1aa7e3b",
    "6378a7411313046c9bfe45fda752c4aab05b1286344bf4d4d6957e05a652d47ce4a178bd609c8bd3ff4af23e332cd7fb",
    "a0c706163ed3f9ce90671612053501ae3dea50c405524d76e7350203010001a38201ba308201b6301d0603551d0e0416",
    "04140c6c729f9633c946f30c5d624367162586b35c54300c0603551d130101ff04023000301f0603551d230418301680",
    "14f0307363f2ef1daccce60932c1fa797ab16950683082010e0603551d2004820105308201013081fe06092a864886f7",
    "636405013081f0302806082b06010505070201161c687474703a2f2f7777772e6170706c652e636f6d2f6170706c6563",
    "613081c306082b060105050702023081b60c81b352656c69616e6365206f6e2074686973206365727469666963617465",
    "20627920616e7920706172747920617373756d657320616363657074616e6365206f6620746865207468656e20617070",
    "6c696361626c65207374616e64617264207465726d7320616e6420636f6e646974696f6e73206f66207573652c206365",
    "72746966696361746520706f6c69637920616e642063657274696669636174696f6e2070726163746963652073746174",
    "656d656e74732e302f0603551d1f042830263024a022a020861e687474703a2f2f63726c2e6170706c652e636f6d2f61",
    "736963612e63726c300e0603551d0f0101ff0404030205a03013060a2a864886f76364060c020101ff04020500300d06",
    "092a864886f70d01010505000382010100b347d3237a8172d722b7d84c8795a6d8a14cb55d8f8e7dc0cdfea6640c98f7",
    "5c954a2ab6158df1adb3209074c15a4618bd22d0d47e4f86363442f2ba7a177bda5aa821892cb143d6253caabe8d5406",
    "44141b808712a8b9aca376f6d4aac953799d19c8e00b0b7b00857cfec6402ae4a013150e6fe45517472585389645da25",
    "2dc76c61333a06af0b919f13b3fec29f0374542e93c69f6047ebee2b560fa559e2f66c6a1ac880d42d94e36419018032",
    "b576121c2ec6db99027f872811739945209a0f05acf407edd0d31e2f32ecb49c8a2917462353fdca71fa14cf81361a56",
    "74bf1e8fd06974d1d8b154136fc2ab1d2cb1887a75d7062b385665181e7cc1c5ab",
);

const ENDPOINT_REPLY_HEX: &str = concat!(
    "0231d5e62def05fdd829bd7b4541bcfee7000004e0c3a3bb6be3623a5cae1b5e1163fa7c12963211309ef10b6fcd5fd7",
    "ae5a4aab406ccbd07e469be6d2a499af90b9f95cf0269367b574cc0ab15a215c5ef053ea513beb64a8df9a5f35c8e5f1",
    "0d66b1ef95b3b7a2c0093b490d46fbca2862625f06fc43ca0b0dfa07035b3b995133d53d013a701f2f2980fa19019eb7",
    "f3705c4d41ed9d8239fa6f3f0227a425eff6eeb1c12c652322c2849469138ad2002be45d2a4b1ce6b835c965e35d6008",
    "f19ff6e9ffe945fe31c1afce2fa52efdb649b32d117df7cab5d4b1ef8336060d5cff51cfe456f7c5453abf76089abf4b",
    "628b2e32d7d51f0e87acae7269e92b503edd21c947154db7e7fa55eb463ced675f8b4684867c9c625bd3217b17dedea1",
    "a946eecb31d8f5292fd51b6821a66ce618c40fad462ee31b504a93d8e8ac07d009388a9b28cc92714b163c03e3e0a6d7",
    "178da6615897448890a1792c6e7b1c4b530c272cb3d3ff53c15228235da9ce2c1476688d2678071680a4da13e88c04d5",
    "26cc64e7c61df9396ccbc5865459af56a66bd5960259e1eb7962cbf391d227a91a109b25602afecc29877e7d0a0a3c44",
    "ab2596af7ba9bd492a2793d39833e061ec3bfbe3e6778b815ef9ba22a3ed67a454b576b852d14c72c02447eaff9ae938",
    "5f8e638dc44ec4c436f5216869d5bd089edee8288eaa1b1125ba3c16d338e149d3acd848e02a2387c4b32c48f0b3a6e3",
    "a7039eb09ab3b9d49c324f1c9500d2dda2ba244debe4893375cb3ea3412320cb2501d162a69152b255d1332c8464804e",
    "94a14fdb4317d3d8b3851bcba89ff31b79b09019e4ff87a4837f23ae6ba7d736625584c4cbd5bb211a0bac67055eb102",
    "6f4cf094101fb0cbfb794920bb0d2df984a75e8980a1d65a256302201b6c701fd4459bbb32348933059b532b4458e885",
    "b02bbcf200bb109ebb3fa3a19a5bb7f50c50205838a7783679d25efca5411a06559a0d73bfced67947413846a8deebe1",
    "660de802bc66ec5ba50c0ad786f216e3f7ef41e5aa4086af4eae0221f3b8e69415d6ca58c73fab9e29fdcb54a3c23ad7",
    "038ed5641884a55bde5029fc36ae1f9f37315445b7924da6cabbb3e6eb60d75f61af1a29bfb07c74fbd1aff45635568e",
    "e6c6fc694d51862d123af9d8888beb2f2755bd8b2ad4638c5e97f57b363318a5a600ab386b5d5f3dd3245e594aa71c9b",
    "f846378ae14afe51ab8d20a39538c1a0e5a29110eb055c622702507bc3a236f2885103ee38aaf3b17e9c8c15fe88b822",
    "18ed04b3c2f92412829d561631072d7f1737eddd9b2d78a2f7226f3f856b918d601198be350b1da1d9950cd8e750e0ef",
    "32d2b8794fe6f981226da9fdc79c31b9cc488ebcf757707c9ba184e711eca062e8ae6bb1557bd2fcb09f65193a3cf281",
    "0e35eaf6e46f16bdc0ac712d2f34212d8b058c8049e28a8614bbabfe201205ca405abca9e8531c0bd4a0c56865eaa7d1",
    "d9a9d9d0f066c1a5d0212ad9a209f8321023171720a5ccc87bc1a28ae5941ee6fdd683c72a292e71608c4f3397283429",
    "859401079720cce2be10f9a9eae41edefe3dc1490fcd992f16b5660914a75bee9d2690141cd6ed135c2fc2adf5b0907f",
    "112dc78181706fd5ee25168baefbc53b410b587dd415c2663f6e1bdd27c3deeca008b1481cabd3edeca870604715db66",
    "25f762316461e75e3f87e70bbd86558ce98473458f9cd66c306bc20075713cebd862c516a37392a24bb4794a259f59f9",
    "33212df9f86ba00eeef19be0cfee35b8e13c28e2c701f4401c84ee3bc84794751e3a0cd93942fff3ce7b000000860505",
    "c4f81940bf457b4df16b02e944c2e6796b118cac16927491c4d3ca53fc645d2b28e847537366e04eea028e503fe77ccf",
    "19006af4e2820ee0089a80020adcea4cf1ba29f966007e0a28a39c8495dfcdbd551c9a8b29ce591ac9e70872ef3799a7",
    "df9662f1c6e781d9ee83a73d814975955df48b045a46af11c07f80743dc62a69c534d56f",
);

const ANDROID_REQUEST_HEX: &str = concat!(
    "01084a743fd1933b639063eb17d7a4e958ab9b582d3fab2466b524f6345b7a967d6290bd10fb1aed7090ae1851685f8f",
    "769451b43c08343345559cf12245b925e5adb39d63c4efddc836c9280b966219a2f19d4a2d64436a1029f3abc406aec9",
    "1c03fd2e19346562adfa41b7fa7cde2d26a6c11719e553115f8f1d33abcb6464cca7dbb23ca2865f0550f17a6d020f79",
    "07347ac70140ef333891f72aa876819d4c04d6240690b4921e26d220fb9d8ac93a56765d51fc7ec842716b1344d0736a",
    "009f2671b594b1e3a93f071e8177673a15fb2f6af878685d46b159806bd770b7dffbad2e1051908594e577ecd2b1baf9",
    "360ddbd9d66286be0eb1adbc092546653a41760cbb6277397d7e78797a7b7c7d7e7f808182838485868700000030b290",
    "f428d2c18fb329fb492a18a9aec119368ad1a207112fb3f2973c14394cfe3a468a0ae63eda02a6dabe66b8e757c20280",
    "2eccef1fd9a60dc6906e9c5bf9d260c804cd",
);

const MACOS_REQUEST_HEX: &str = concat!(
    "01084a743fd1933b639063eb17d7a4e958ab9b582d3fab2466b524f6345b7a967d6290bd10fb1aed7090ae1851685f8f",
    "769451b43c08343345559cf12245b925e5adb39d63c4efddc836c9280b966219a2f19d4a2d64436a1029f3abc406aec9",
    "1c03fd2e19346562adfa41b7fa7cde2d26a6c11719e553115f8f1d33abcb6464cca7dbb23ca2865f0550f17a6d020f79",
    "07347ac70140ef333891f72aa876819d4c04d6240690b4921e26d220fb9d8ac93a56765d51fc7ec842716b1344d0736a",
    "009f2671b594b1e3a93f071e8177673a15fb2f6af878685d46b159806bd770b7dffbad2e1051908594e577ecd2b1baf9",
    "360ddbd9d66286be0eb1adbc092546653a41760cbb6277397d7e78797a7b7c7d7e7f808182838485868700000030dfe5",
    "61ee49d103dd0b911594080a07b2d63de1b0a2b0e9dc2ffdfad499e3c5c906eb607ebaa84814df93009daa61d34fa1d0",
    "8e269c887928aa61b2f2879b1a24d716731c",
);

const MACOS_PROFILE_CERTIFICATE_HEX: &str = concat!(
    "84aebea5ad46210bc5690ee4d19e15507d3f62c51e79966ceb57092816d93984e084a285e7bac22103aafd0eac5b3d78",
    "803c54bad4f141b3989bb91df03bb797d99daf6a0406561be0665f4b73208059f3089ca3e4c7100116f31e927f7eb03f",
    "6a67c34ad7a59ed0dc9e2d05889eee131cdff6e67f0410427cf86f7ceeb01b79007df709182bcac80888563bdad557ba",
    "ea6c251eaa81f8b22caa1a8f272b3b122bca8a20f659bd47c247ca4a88ec06c5c55555bbf8db20bc8fafd73db2b52c01",
    "46a189ad7e0a07770842793f58fbc2a986c5fc505698c7d12d5647d78ff34e64a0a3f0be5a3bd7dd073f4b79771e0c20",
    "0a0aa89f12eaa6d5e2b06ceb8d5e0d78",
);

const BLOB_HEX: &str = concat!(
    "030000004200000100abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef",
    "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef",
    "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef",
    "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef",
    "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef",
    "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab00000019aab954ba37bd8114a744c2105ef0fa27707172",
    "7374757677780000009f01f4401c84ee3bc84794751e3a0cd93942fff3ce7b000000860505c4f81940bf457b4df16b02",
    "e944c2e6796b118cac16927491c4d3ca53fc645d2b28e847537366e04eea028e503fe77ccf19006af4e2820ee0089a80",
    "020adcea4cf1ba29f966007e0a28a39c8495dfcdbd551c9a8b29ce591ac9e70872ef3799a7df9662f1c6e781d9ee83a7",
    "3d814975955df48b045a46af11c07f80743dc62a69c534d56f00000000000000",
);

const SIGNATURE_HEX: &str = concat!(
    "02000102030405060708090a0b0c0d0e0f0561f75daf7a21389abc30d1a7028534000001d0030000004200000100abcd",
    "efabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd",
    "efabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd",
    "efabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd",
    "efabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd",
    "efabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd",
    "efabcdefabcdefabcdefabcdefab00000019aab954ba37bd8114a744c2105ef0fa277071727374757677780000009f01",
    "f4401c84ee3bc84794751e3a0cd93942fff3ce7b000000860505c4f81940bf457b4df16b02e944c2e6796b118cac1692",
    "7491c4d3ca53fc645d2b28e847537366e04eea028e503fe77ccf19006af4e2820ee0089a80020adcea4cf1ba29f96600",
    "7e0a28a39c8495dfcdbd551c9a8b29ce591ac9e70872ef3799a7df9662f1c6e781d9ee83a73d814975955df48b045a46",
    "af11c07f80743dc62a69c534d56f00000000000000",
);

fn der_length(output: &mut Vec<u8>, length: usize) {
    if length < 128 {
        output.push(length as u8);
    } else if length <= 255 {
        output.extend([0x81, length as u8]);
    } else {
        output.extend([0x82, (length >> 8) as u8, length as u8]);
    }
}

fn der_tlv(output: &mut Vec<u8>, tag: u8, value: &[u8]) {
    output.push(tag);
    der_length(output, value.len());
    output.extend(value);
}

fn der_sequence(value: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    der_tlv(&mut output, 0x30, value);
    output
}

fn synthetic_certificate_container(modulus: &[u8; 256], marker: bool) -> Vec<u8> {
    let mut tbs = Vec::new();
    der_tlv(&mut tbs, 0x02, &[1, 2, 3, 4, 5, 6, 7, 8]);
    for _ in 0..4 {
        tbs.extend(der_sequence(&[]));
    }
    let mut der_modulus = vec![0];
    der_modulus.extend(modulus);
    let mut key_body = Vec::new();
    der_tlv(&mut key_body, 0x02, &der_modulus);
    der_tlv(&mut key_body, 0x02, &[1, 0, 1]);
    let mut key_bits = vec![0];
    key_bits.extend(der_sequence(&key_body));
    let mut spki = der_sequence(&[]);
    der_tlv(&mut spki, 0x03, &key_bits);
    tbs.extend(der_sequence(&spki));
    if marker {
        let mut extension = Vec::new();
        der_tlv(&mut extension, 0x06, &super::data::certificate_marker);
        der_tlv(&mut extension, 0x04, &[0x05, 0x00]);
        let extensions = der_sequence(&der_sequence(&extension));
        der_tlv(&mut tbs, 0xa3, &extensions);
    }
    let mut certificate = der_sequence(&tbs);
    let algorithm = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ];
    certificate.extend(der_sequence(&algorithm));
    der_tlv(&mut certificate, 0x03, &[0]);
    let certificate = der_sequence(&certificate);
    let mut container = vec![1, 1, 0, 0, 0, 0];
    container[2..6].copy_from_slice(&(certificate.len() as u32).to_be_bytes());
    container.extend(certificate);
    container
}

fn pinned_root_modulus() -> [u8; 256] {
    num_bigint::BigUint::parse_bytes(certificate::TRUSTED_ROOT_MODULUS_HEX.as_bytes(), 16)
        .unwrap()
        .to_bytes_be()
        .try_into()
        .unwrap()
}

#[test]
fn certificate_chain_rejects_an_untrusted_root() {
    let mut modulus = [0u8; 256];
    modulus[0] = 0x80;
    modulus[255] = 1;
    let container = synthetic_certificate_container(&modulus, true);
    assert!(certificate::certificate_parameters(&container).is_err());
}

#[test]
fn certificate_leaf_requires_the_sap_marker() {
    let container = synthetic_certificate_container(&pinned_root_modulus(), false);
    assert!(certificate::certificate_parameters(&container).is_err());
}

#[test]
fn certificate_chain_rejects_a_broken_link() {
    let mut container = unhex(CERTIFICATE_HEX);
    *container.last_mut().unwrap() ^= 1;
    assert!(certificate::certificate_parameters(&container).is_err());
}

#[test]
fn android_request_matches_cpp() {
    let certificate = unhex(CERTIFICATE_HEX);
    let entropy = fixed_entropy();
    let session = SapSession::new(&certificate, SapPlatform::Android, &entropy);
    assert_eq!(session.request(), unhex(ANDROID_REQUEST_HEX).as_slice());
    assert!(!session.ready());
}

#[test]
fn macos_profile_certificate_and_request_match_cpp() {
    let certificate = unhex(CERTIFICATE_HEX);
    let entropy = fixed_entropy();
    assert_eq!(
        macos_certificate::make_macos_profile_certificate(&entropy.certificate).unwrap(),
        unhex(MACOS_PROFILE_CERTIFICATE_HEX).as_slice()
    );
    let session = SapSession::new(&certificate, SapPlatform::MacOs, &entropy);
    assert_eq!(session.request(), unhex(MACOS_REQUEST_HEX).as_slice());
}

#[test]
fn finish_and_sign_match_cpp() {
    let certificate = unhex(CERTIFICATE_HEX);
    let entropy = fixed_entropy();
    let mut session = SapSession::new(&certificate, SapPlatform::Android, &entropy);
    session.finish(&unhex(ENDPOINT_REPLY_HEX));
    assert!(session.ready());

    let nonce: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    let signature = session.sign_with_nonce(b"hello", &nonce);
    assert_eq!(signature, unhex(SIGNATURE_HEX));
    assert_eq!(&signature[1..17], &nonce);
    assert_eq!(&signature[37..], unhex(BLOB_HEX).as_slice());
    assert_eq!(
        signature[33..37],
        (unhex(BLOB_HEX).len() as u32).to_be_bytes()
    );
    assert_eq!(
        session.sign_with_nonce(b"hello", &nonce),
        session.sign_with_nonce(b"hello", &nonce)
    );
}

#[test]
fn signature_framing_and_nonce_determinism() {
    let certificate = unhex(CERTIFICATE_HEX);
    let entropy = fixed_entropy();
    let mut session = SapSession::new(&certificate, SapPlatform::Android, &entropy);
    session.finish(&unhex(ENDPOINT_REPLY_HEX));
    let nonce = [0x42u8; 16];
    let signature = session.sign_with_nonce(b"{}", &nonce);
    assert_eq!(signature[0], 2);
    assert_eq!(&signature[1..17], &[0x42; 16]);
    let blob_len = u32::from_be_bytes(signature[33..37].try_into().unwrap()) as usize;
    assert!(blob_len == 448 || blob_len == 464);
    assert_eq!(signature.len(), 37 + blob_len);
    assert_eq!(signature, session.sign_with_nonce(b"{}", &[0x42; 16]));
    assert_ne!(
        &signature[17..33],
        &session.sign_with_nonce(b"{}", &[0x43; 16])[17..33]
    );
    // A fresh random nonce is different from the fixed one.
    let random_signature = session.sign(b"{}");
    assert_ne!(&random_signature[1..17], &nonce);
    assert_eq!(random_signature.len(), signature.len());
}

// The wire contract from the C++ Store client: the certificate and setup
// reply are plist `data` values, the setup body is a plist dictionary with
// `sign-sap-setup-buffer`, and the URL bag names both endpoints.
#[test]
#[ignore = "live network: performs a real Apple SAP setup exchange"]
fn live_setup_and_sign() {
    let agent = crate::https::apple_agent();
    let bag_response = agent
        .get("https://init.itunes.apple.com/bag.xml?ix=6")
        .call()
        .expect("bag HTTP");
    let bag: plist::Value =
        plist::from_bytes(&bag_response.into_string().expect("bag body").into_bytes())
            .expect("bag plist");
    let bag = bag.as_dictionary().expect("bag dictionary");
    let bag = bag
        .get("urlBag")
        .and_then(plist::Value::as_dictionary)
        .unwrap_or(bag);
    let certificate_url = bag
        .get("sign-sap-setup-cert")
        .and_then(plist::Value::as_string)
        .expect("sign-sap-setup-cert URL");
    let setup_url = bag
        .get("sign-sap-setup")
        .and_then(plist::Value::as_string)
        .expect("sign-sap-setup URL");

    let certificate_response = agent.get(certificate_url).call().expect("certificate HTTP");
    let certificate: plist::Value = plist::from_bytes(
        &certificate_response
            .into_string()
            .expect("certificate body")
            .into_bytes(),
    )
    .expect("certificate plist");
    let certificate = certificate
        .as_dictionary()
        .and_then(|dictionary| dictionary.get("sign-sap-setup-cert"))
        .and_then(plist::Value::as_data)
        .expect("sign-sap-setup-cert data");

    let entropy = SapEntropy::random();
    let mut session = SapSession::new(certificate, SapPlatform::Android, &entropy);
    let mut setup = plist::Dictionary::new();
    setup.insert(
        "sign-sap-setup-buffer".into(),
        plist::Value::Data(session.request().to_vec()),
    );
    let mut body = Vec::new();
    plist::to_writer_xml(&mut body, &plist::Value::Dictionary(setup)).expect("setup plist");
    let response = agent
        .post(setup_url)
        .set("Content-Type", "application/x-apple-plist")
        .send_bytes(&body)
        .expect("setup HTTP");
    let reply: plist::Value =
        plist::from_bytes(&response.into_string().expect("reply body").into_bytes())
            .expect("reply plist");
    let reply = reply
        .as_dictionary()
        .and_then(|dictionary| dictionary.get("sign-sap-setup-buffer"))
        .and_then(plist::Value::as_data)
        .expect("sign-sap-setup-buffer data");
    session.finish(reply);
    assert!(session.ready());

    let nonce = [0x42u8; 16];
    let signature = session.sign_with_nonce(b"{}", &nonce);
    assert_eq!(signature[0], 2);
    assert_eq!(&signature[1..17], &nonce);
    let blob_len = u32::from_be_bytes(signature[33..37].try_into().unwrap()) as usize;
    assert!(blob_len == 448 || blob_len == 464);
    assert_eq!(signature.len(), 37 + blob_len);
    assert_eq!(signature, session.sign_with_nonce(b"{}", &nonce));
}

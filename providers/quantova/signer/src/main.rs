// qtv-crypto signing oracle for IETF X.509 interop artifacts (empty context, pure mode).
// Emits hex; driven by the JS cert generator.
use std::env;
fn hx(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn ux(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2],16).unwrap()).collect() }
fn arr32(h: &str) -> [u8;32] { let v=ux(h); let mut a=[0u8;32]; a.copy_from_slice(&v[..32]); a }

fn main() {
    let a: Vec<String> = env::args().collect();
    let cmd = a.get(1).map(|s| s.as_str()).unwrap_or("");
    macro_rules! mldsa { ($m:path, $seed:expr) => {{ use $m as alg;
        let (pk, sk) = alg::keygen(&arr32($seed));
        println!("{}", hx(&pk)); println!("{}", hx(sk.as_bytes())); }}; }
    macro_rules! mldsa_sign { ($m:path, $skh:expr, $msgh:expr) => {{ use $m as alg;
        let skv = ux($skh); let mut sk=[0u8; {use $m as a; a::SECRET_KEY_BYTES}]; sk.copy_from_slice(&skv);
        let sig = alg::sign_os(&sk, &ux($msgh), &[]).expect("sign"); println!("{}", hx(&sig)); }}; }
    macro_rules! mlkem { ($m:path, $seed64:expr) => {{ use $m as alg;
        let v=ux($seed64); let mut d=[0u8;32]; let mut z=[0u8;32];
        d.copy_from_slice(&v[..32]); z.copy_from_slice(&v[32..64]);
        let (ek, dk) = alg::keygen(&d,&z);
        println!("{}", hx(&ek)); println!("{}", hx(dk.as_bytes())); }}; }
    match cmd {
        "mldsa65-keygen"  => mldsa!(qtv_crypto::ml_dsa_65, &a[2]),
        "mldsa87-keygen"  => mldsa!(qtv_crypto::ml_dsa_87, &a[2]),
        "mldsa65-sign"    => mldsa_sign!(qtv_crypto::ml_dsa_65, &a[2], &a[3]),
        "mldsa87-sign"    => mldsa_sign!(qtv_crypto::ml_dsa_87, &a[2], &a[3]),
        "mlkem768-keygen" => mlkem!(qtv_crypto::ml_kem_768, &a[2]),
        "mlkem1024-keygen"=> mlkem!(qtv_crypto::ml_kem_1024, &a[2]),
        "slhdsa-keygen"   => { let (sk,pk)=qtv_crypto::slh_dsa::keygen_os().expect("slh keygen");
                               println!("{}", hx(&pk)); println!("{}", hx(sk.as_bytes())); }
        "slhdsa-sign"     => { let skv=ux(&a[2]); let mut sk=[0u8; qtv_crypto::slh_dsa::SECRET_KEY_BYTES];
                               sk.copy_from_slice(&skv);
                               let sig=qtv_crypto::slh_dsa::sign_os(&sk,&ux(&a[3]),&[]).expect("slh sign");
                               println!("{}", hx(&sig)); }
        "selftest" => {
            let s32="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
            let s64=format!("{}{}", s32, s32);
            for (n,kg,sg) in [("mldsa65","mldsa65-keygen","mldsa65-sign"),("mldsa87","mldsa87-keygen","mldsa87-sign")] {
                let out=std::process::Command::new(env::current_exe().unwrap()).args([kg,s32]).output().unwrap();
                let lines:Vec<&str>=std::str::from_utf8(&out.stdout).unwrap().lines().collect();
                let (pk,sk)=(lines[0],lines[1]);
                let so=std::process::Command::new(env::current_exe().unwrap()).args([sg,sk,"deadbeef"]).output().unwrap();
                let sig=std::str::from_utf8(&so.stdout).unwrap().trim();
                println!("{} pk={} sk={} sig={}", n, pk.len()/2, sk.len()/2, sig.len()/2);
            }
            let ko=std::process::Command::new(env::current_exe().unwrap()).args(["slhdsa-keygen"]).output().unwrap();
            let kl:Vec<&str>=std::str::from_utf8(&ko.stdout).unwrap().lines().collect();
            println!("slhdsa pk={} sk={}", kl[0].len()/2, kl[1].len()/2);
            let mk=std::process::Command::new(env::current_exe().unwrap()).args(["mlkem768-keygen",&s64]).output().unwrap();
            let ml:Vec<&str>=std::str::from_utf8(&mk.stdout).unwrap().lines().collect();
            println!("mlkem768 ek={} dk={}", ml[0].len()/2, ml[1].len()/2);
            let mk2=std::process::Command::new(env::current_exe().unwrap()).args(["mlkem1024-keygen",&s64]).output().unwrap();
            let ml2:Vec<&str>=std::str::from_utf8(&mk2.stdout).unwrap().lines().collect();
            println!("mlkem1024 ek={} dk={}", ml2[0].len()/2, ml2[1].len()/2);
        }
        _ => { eprintln!("unknown cmd"); std::process::exit(2); }
    }
}

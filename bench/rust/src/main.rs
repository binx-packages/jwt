// The same work as ../../bench.bx, with jsonwebtoken. The keys come from
// `openssl` through run.sh: the folder is the first argument.
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize)]
struct Session {
    user: i64,
    name: String,
    city: String,
    roles: Vec<String>,
    iss: String,
    aud: String,
    iat: u64,
    exp: u64,
}

fn timed(name: &str, mut work: impl FnMut() -> usize) {
    let mut n = 1u64;
    loop {
        let start = Instant::now();
        for _ in 0..n {
            std::hint::black_box(work());
        }
        let d = start.elapsed();
        if d.as_millis() > 250 {
            println!("{name} {:.2}", d.as_nanos() as f64 / n as f64 / 1000.0);
            return;
        }
        n *= 2;
    }
}

fn main() {
    let dir = std::env::args().nth(1).expect("the folder with the keys");
    let pem = |name: &str| std::fs::read(format!("{dir}/{name}.pem")).unwrap();
    let secret = pem("rsa")[..32].to_vec();
    for (name, alg, private, public) in [
        ("HS256", Algorithm::HS256, EncodingKey::from_secret(&secret), DecodingKey::from_secret(&secret)),
        ("RS256", Algorithm::RS256, EncodingKey::from_rsa_pem(&pem("rsa")).unwrap(), DecodingKey::from_rsa_pem(&pem("rsa-public")).unwrap()),
        ("ES256", Algorithm::ES256, EncodingKey::from_ec_pem(&pem("ec")).unwrap(), DecodingKey::from_ec_pem(&pem("ec-public")).unwrap()),
        ("EdDSA", Algorithm::EdDSA, EncodingKey::from_ed_pem(&pem("ed")).unwrap(), DecodingKey::from_ed_pem(&pem("ed-public")).unwrap()),
    ] {
        let mut header = Header::new(alg);
        header.kid = Some("2027".into());
        let sign = || {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let s = Session {
                user: 42,
                name: "Ana Tremblay".into(),
                city: "Montreal".into(),
                roles: vec!["clerk".into(), "admin".into()],
                iss: "https://shop.example".into(),
                aud: "shop".into(),
                iat: now,
                exp: now + 900,
            };
            encode(&header, &s, &private).unwrap()
        };
        let token = sign();
        timed(&format!("{name}-sign"), || sign().len());

        let mut v = Validation::new(alg);
        v.set_issuer(&["https://shop.example"]);
        v.set_audience(&["shop"]);
        timed(&format!("{name}-check"), || decode::<Session>(&token, &public, &v).unwrap().claims.roles.len());
    }
}

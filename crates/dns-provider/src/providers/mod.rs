mod cloudflare;
mod digitalocean;
#[cfg(test)]
mod tests;

pub use cloudflare::Cloudflare;
pub use digitalocean::DigitalOcean;

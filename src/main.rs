use actix_web::{
    post, get, web, App, HttpServer, Responder,
    HttpResponse, HttpRequest,
    middleware::Logger,
    dev::Payload, Error, FromRequest,
    error::ErrorUnauthorized,
    ResponseError, http::StatusCode,
};

use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::{env, path::Path};
use std::future::{ready, Ready};
use std::time::{SystemTime, UNIX_EPOCH};

use dotenvy::dotenv;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use argon2::password_hash::{SaltString, PasswordHash};
use argon2::password_hash::rand_core::OsRng;

use jsonwebtoken::{encode, decode, Header, EncodingKey, DecodingKey, Validation};
use validator::Validate;
use thiserror::Error;

/* =========================
   MODELS
========================= */

#[derive(Deserialize, Validate)]
struct UserProfile {
    #[validate(length(min = 3, max = 20))]
    username: String,

    #[validate(length(min = 8, max = 128))]
    password: String,
}

#[derive(Serialize, sqlx::FromRow)]
struct User {
    id: i64,
    username: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    exp: usize,
}

#[derive(Serialize)]
struct AuthenticatedUser {
    username: String,
}

#[derive(Deserialize)]
struct PaginationQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Deserialize, Validate)]
struct CreateSecret {
    #[validate(length(min = 1, max = 100))]
    title: String,
    #[validate(length(min = 1))]
    content: String,
}

#[derive(Serialize, sqlx::FromRow)]
struct SecretResponse {
    id: i64,
    title: String,
    content: String,
    username: String,
}

/* =========================
   CUSTOM ERROR
========================= */

#[derive(Error, Debug)]
pub enum VaultError {
    #[error("Database error")]
    DbError(#[from] sqlx::Error),

    #[error("User already exists")]
    UserExists,

    #[error("Invalid credentials")]
    InvalidAuth,

    #[error("Invalid input")]
    InvalidInput,

    #[error("Username is reserved")]
    ReservedUsername,

    #[error("Internal server error")]
    InternalError,
}

impl ResponseError for VaultError {
    fn status_code(&self) -> StatusCode {
        match self {
            VaultError::DbError(_) => StatusCode::INTERNAL_SERVER_ERROR,
            VaultError::UserExists => StatusCode::CONFLICT,
            VaultError::InvalidAuth => StatusCode::UNAUTHORIZED,
            VaultError::InvalidInput => StatusCode::BAD_REQUEST,
            VaultError::ReservedUsername => StatusCode::BAD_REQUEST,
            VaultError::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

/* =========================
   HELPER FUNCTIONS
========================= */

pub fn is_system_reserved_name(username: &str) -> bool {
    if username.trim().is_empty() {
        return false;
    }
    let reserved = ["admin", "root", "administrator", "system", "vault"];
    let lower = username.to_lowercase();
    reserved.iter().any(|&r| r == lower)
}

/* =========================
   AUTH EXTRACTOR
========================= */

impl FromRequest for AuthenticatedUser {
    type Error = Error;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        let auth_header = match req.headers().get("Authorization") {
            Some(h) => match h.to_str() {
                Ok(v) => v,
                Err(_) => return ready(Err(ErrorUnauthorized("Invalid header"))),
            },
            None => return ready(Err(ErrorUnauthorized("Missing Authorization header"))),
        };

        let token = match auth_header.strip_prefix("Bearer ") {
            Some(t) => t.trim(),
            None => return ready(Err(ErrorUnauthorized("Invalid token format"))),
        };

        let secret = env::var("JWT_SECRET").unwrap_or_else(|_| "dev_secret".into());

        match decode::<Claims>(
            token,
            &DecodingKey::from_secret(secret.as_bytes()),
            &Validation::default(),
        ) {
            Ok(data) => ready(Ok(AuthenticatedUser { username: data.claims.sub })),
            Err(_) => ready(Err(ErrorUnauthorized("Invalid or expired token"))),
        }
    }
}

/* =========================
   ROUTES
========================= */

#[get("/status")]
async fn get_status(pool: web::Data<SqlitePool>) -> impl Responder {
    match sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM users")
        .fetch_one(pool.get_ref())
        .await
    {
        Ok((count,)) => HttpResponse::Ok().json(serde_json::json!({
            "status": "ok",
            "users_count": count
        })),
        Err(_) => HttpResponse::Ok().json(serde_json::json!({
            "status": "ok",
            "users_count": 0
        })),
    }
}

#[post("/profile")]
async fn create_profile(
    pool: web::Data<SqlitePool>,
    user: web::Json<UserProfile>,
) -> Result<HttpResponse, VaultError> {
    user.validate().map_err(|_| VaultError::InvalidInput)?;

    if is_system_reserved_name(&user.username) {
        return Err(VaultError::ReservedUsername);
    }

    let salt = SaltString::generate(&mut OsRng);
    let hashed = Argon2::default()
        .hash_password(user.password.as_bytes(), &salt)
        .map_err(|_| VaultError::InternalError)?
        .to_string();

    sqlx::query("INSERT INTO users (username, password_hash) VALUES (?, ?)")
        .bind(&user.username)
        .bind(&hashed)
        .execute(pool.get_ref())
        .await
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                VaultError::UserExists
            } else {
                VaultError::DbError(e)
            }
        })?;

    Ok(HttpResponse::Created().json(serde_json::json!({
        "message": "User created successfully"
    })))
}

#[post("/login")]
async fn login(
    pool: web::Data<SqlitePool>,
    user: web::Json<UserProfile>,
) -> impl Responder {
    let row: Result<(String,), _> = sqlx::query_as(
        "SELECT password_hash FROM users WHERE username = ?"
    )
    .bind(&user.username)
    .fetch_one(pool.get_ref())
    .await;

    let stored_hash = match row {
        Ok(r) => r.0,
        Err(_) => return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "Invalid credentials"
        })),
    };

    let parsed_hash = match PasswordHash::new(&stored_hash) {
        Ok(h) => h,
        Err(_) => return HttpResponse::InternalServerError().json(serde_json::json!({
            "error": "Server error"
        })),
    };

    if Argon2::default()
        .verify_password(user.password.as_bytes(), &parsed_hash)
        .is_err()
    {
        return HttpResponse::Unauthorized().json(serde_json::json!({
            "error": "Invalid credentials"
        }));
    }

    let secret = env::var("JWT_SECRET").unwrap_or_else(|_| "dev_secret".into());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();

    let claims = Claims {
        sub: user.username.clone(),
        exp: (now + 3600) as usize,
    };

    let token = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    ).unwrap_or_default();

    HttpResponse::Ok().json(serde_json::json!({ "token": token }))
}

#[get("/users")]
async fn get_users(
    _user: AuthenticatedUser,
    pool: web::Data<SqlitePool>,
    query: web::Query<PaginationQuery>,
) -> impl Responder {
    let limit = query.limit.unwrap_or(10);
    let offset = query.offset.unwrap_or(0);

    let users = sqlx::query_as::<_, User>(
        "SELECT id, username FROM users LIMIT ? OFFSET ?"
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(pool.get_ref())
    .await
    .unwrap_or_default();

    HttpResponse::Ok().json(users)
}

#[post("/secrets")]
async fn add_secret(
    user: AuthenticatedUser,
    pool: web::Data<SqlitePool>,
    json: web::Json<CreateSecret>,
) -> Result<HttpResponse, VaultError> {
    json.validate().map_err(|_| VaultError::InvalidInput)?;

    let user_id: (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = ?")
        .bind(&user.username)
        .fetch_one(pool.get_ref())
        .await
        .map_err(VaultError::DbError)?;

    sqlx::query("INSERT INTO secrets (title, content, user_id) VALUES (?, ?, ?)")
        .bind(&json.title)
        .bind(&json.content)
        .bind(user_id.0)
        .execute(pool.get_ref())
        .await
        .map_err(VaultError::DbError)?;

    Ok(HttpResponse::Created().json(serde_json::json!({"message": "Secret created"})))
}

#[get("/secrets")]
async fn get_my_secrets(
    user: AuthenticatedUser,
    pool: web::Data<SqlitePool>,
) -> Result<HttpResponse, VaultError> {
    let secrets = sqlx::query_as::<_, SecretResponse>(
        "SELECT s.id, s.title, s.content, u.username 
         FROM secrets s 
         INNER JOIN users u ON s.user_id = u.id 
         WHERE u.username = ?"
    )
    .bind(&user.username)
    .fetch_all(pool.get_ref())
    .await
    .map_err(VaultError::DbError)?;

    Ok(HttpResponse::Ok().json(secrets))
}

/* =========================
   MAIN
========================= */

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    dotenv().ok();
    tracing_subscriber::fmt().init();

    let db_url = env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://vault.db".to_string());
    let port: u16 = env::var("SERVER_PORT")
        .unwrap_or_else(|_| "8080".to_string())
        .parse()
        .unwrap();

    if let Some(path) = db_url.strip_prefix("sqlite://") {
        if !Path::new(path).exists() {
            std::fs::File::create(path).ok();
        }
    }

    let pool = SqlitePool::connect(&db_url).await.expect("Failed to connect to database");

    // Create tables
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )"
    )
    .execute(&pool)
    .await
    .expect("Failed to create users table");

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS secrets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )"
    )
    .execute(&pool)
    .await
    .expect("Failed to create secrets table");

    println!("🚀 Server running on http://127.0.0.1:{}", port);

    HttpServer::new(move || {
        App::new()
            .wrap(Logger::default())
            .app_data(web::Data::new(pool.clone()))
            .service(get_status)
            .service(create_profile)
            .service(login)
            .service(get_users)
            .service(add_secret)
            .service(get_my_secrets)
    })
    .bind(("127.0.0.1", port))?
    .run()
    .await
}

/* =========================
   UNIT TESTS
========================= */

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn test_is_system_reserved_name() {
        let reserved = vec!["admin", "ADMIN", "Root", "administrator", "SYSTEM", "vault"];
        for name in reserved {
            assert!(is_system_reserved_name(name), "'{}' should be reserved", name);
        }

        let allowed = vec!["sadik_kabir", "bendo_shop", "john123", "adm", "rooter"];
        for name in allowed {
            assert!(!is_system_reserved_name(name), "'{}' should be allowed", name);
        }
    }
}

/* =========================
   INTEGRATION TESTS
========================= */

#[cfg(test)]
mod integration_tests {
    use super::*;
    use actix_web::{test, web, App};

    #[actix_web::test]
    async fn test_get_status_ok() {
        // Setup in-memory SQLite database
        let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
       
        // Create required table
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )"
        )
        .execute(&pool)
        .await
        .unwrap();

        // Initialize test app
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .service(get_status)
        ).await;

        // Make test request
        let req = test::TestRequest::get().uri("/status").to_request();
       
        // Call service
        let resp = test::call_service(&app, req).await;
        
        // Assertions
        assert!(resp.status().is_success());
       
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(body["status"], "ok");
        assert_eq!(body["users_count"], 0);
    }
}
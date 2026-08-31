const initSqlJs = require('sql.js');
const bcrypt = require('bcrypt');
const fs = require('fs');
const path = require('path');

const DB_PATH = path.join(__dirname, 'chat.sqlite');

let dbInstance = null;

async function initDatabase() {
  const SQL = await initSqlJs();
  
  try {
    if (fs.existsSync(DB_PATH)) {
      const fileBuffer = fs.readFileSync(DB_PATH);
      dbInstance = new SQL.Database(fileBuffer);
    } else {
      dbInstance = new SQL.Database();
    }
  } catch (err) {
    console.error('Error loading database, creating new:', err);
    dbInstance = new SQL.Database();
  }

  // Create tables
  dbInstance.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      nickname TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      is_admin INTEGER DEFAULT 0,
      is_banned INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  dbInstance.run(`
    CREATE TABLE IF NOT EXISTS friendships (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      friend_id INTEGER NOT NULL,
      status TEXT DEFAULT 'pending',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id),
      FOREIGN KEY(friend_id) REFERENCES users(id),
      UNIQUE(user_id, friend_id)
    )
  `);

  dbInstance.run(`
    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id INTEGER NOT NULL,
      receiver_id INTEGER NOT NULL,
      content TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(sender_id) REFERENCES users(id),
      FOREIGN KEY(receiver_id) REFERENCES users(id)
    )
  `);

  // Create default admin account (Fixed check)
  const adminCheck = dbInstance.exec("SELECT id FROM users WHERE nickname = 'admin'");
  const adminExists = adminCheck.length > 0 && adminCheck[0].values.length > 0;
  
  if (!adminExists) {
    const hashedPassword = bcrypt.hashSync('admin123', 10);
    const insertStmt = dbInstance.prepare("INSERT INTO users (email, nickname, password, is_admin) VALUES (?, ?, ?, 1)");
    insertStmt.run(['admin@chatapp.com', 'admin', hashedPassword]);
    insertStmt.free();
    saveDatabase();
    console.log('✅ Default admin created - nickname: admin, password: admin123');
  } else {
    saveDatabase();
    console.log('✅ Database loaded (Admin already exists)');
  }
}

function saveDatabase() {
  if (dbInstance) {
    const data = dbInstance.export();
    const buffer = Buffer.from(data);
    fs.writeFileSync(DB_PATH, buffer);
  }
}

// Helper methods to perfectly match better-sqlite3 API
const database = {
  init: initDatabase,
  
  prepare(sql) {
    return {
      get(...params) {
        try {
          const stmt = dbInstance.prepare(sql);
          if (params.length > 0) stmt.bind(params);
          if (stmt.step()) {
            const result = stmt.getAsObject();
            stmt.free();
            return result;
          }
          stmt.free();
          return null;
        } catch (err) {
          console.error('SQL GET Error:', err.message);
          return null;
        }
      },
      
      all(...params) {
        try {
          const stmt = dbInstance.prepare(sql);
          if (params.length > 0) stmt.bind(params);
          const results = [];
          while (stmt.step()) {
            results.push(stmt.getAsObject());
          }
          stmt.free();
          return results;
        } catch (err) {
          console.error('SQL ALL Error:', err.message);
          return [];
        }
      },
      
      run(...params) {
        try {
          const stmt = dbInstance.prepare(sql);
          if (params.length > 0) stmt.bind(params);
          stmt.run();
          const changes = dbInstance.getRowsModified();
          
          let lastInsertRowid = null;
          const idStmt = dbInstance.prepare("SELECT last_insert_rowid() as id");
          if (idStmt.step()) {
            lastInsertRowid = idStmt.getAsObject().id;
          }
          idStmt.free();
          stmt.free();
          
          saveDatabase();
          
          return { changes, lastInsertRowid };
        } catch (err) {
          console.error('SQL RUN Error:', err.message);
          return { changes: 0, lastInsertRowid: null };
        }
      }
    };
  },
  
  exec(sql) {
    try {
      dbInstance.run(sql);
      saveDatabase();
    } catch (err) {
      console.error('SQL EXEC Error:', err.message);
    }
  },
  
  close() {
    if (dbInstance) {
      saveDatabase();
      dbInstance.close();
    }
  }
};

module.exports = database;
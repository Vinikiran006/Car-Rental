/**
 * Car Rental Backend Server
 * Node.js + Express + MySQL + JWT authentication + Reviews (car & service) & Payments
 * 
 * Run with:
 *   npm install express mysql2 bcrypt jsonwebtoken cors body-parser
 *   node server.js
 */

const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const bodyParser = require('body-parser');

const app = express();
const SECRET_KEY = 'your_secret_key_here_change_this_to_a_secure_random_key';
const PORT = process.env.PORT || 3000;

// Configure MySQL connection parameters
const dbConfig = {
  host: 'localhost',
  user: 'root',
  password: 'Vinith@066',
  database: 'car_rental',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
};

// Middleware
app.use(cors());  // Allow all origins - adjust for production
app.use(bodyParser.json());

// MySQL connection pool
let pool;

async function initDb() {
  try {
    pool = await mysql.createPool(dbConfig);

    // Create tables if not exist
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        email VARCHAR(255) NOT NULL UNIQUE,
        password VARCHAR(255) NOT NULL
      )
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS cars (
        id INT PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        type VARCHAR(100) NOT NULL,
        seats INT NOT NULL,
        price_per_day DECIMAL(10,2) NOT NULL,
        image TEXT
      )
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS bookings (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        car_id INT NOT NULL,
        pickup_date DATE NOT NULL,
        dropoff_date DATE NOT NULL,
        driver_age INT NOT NULL,
        total_price DECIMAL(10,2) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (car_id) REFERENCES cars(id)
      )
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS reviews (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        car_id INT NOT NULL,
        rating INT NOT NULL CHECK(rating >= 1 AND rating <= 5),
        comment TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (car_id) REFERENCES cars(id)
      )
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS service_reviews (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        rating INT NOT NULL CHECK(rating >=1 AND rating <=5),
        comment TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
      )
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS payments (
        id INT AUTO_INCREMENT PRIMARY KEY,
        booking_id INT NOT NULL,
        payment_method VARCHAR(50),
        amount DECIMAL(10,2) NOT NULL,
        status VARCHAR(50) NOT NULL,
        transaction_id VARCHAR(255),
        paid_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (booking_id) REFERENCES bookings(id)
      )
    `);

    // Check if cars table has data, if not insert default cars
    const [rows] = await pool.query("SELECT COUNT(*) as count FROM cars");
    if (rows[0].count === 0) {
      const cars = [
        { id: 1, name: 'Toyota Camry', type: 'Sedan', seats: 5, price_per_day: 50, image: 'https://images.unsplash.com/photo-1503376780353-7e6692767b70?auto=format&fit=crop&w=400&q=80' },
        { id: 2, name: 'Ford Mustang', type: 'Sports', seats: 4, price_per_day: 120, image: 'https://images.unsplash.com/photo-1503736334956-4c8f8e92946d?auto=format&fit=crop&w=400&q=80' },
        { id: 3, name: 'Honda CR-V', type: 'SUV', seats: 7, price_per_day: 80, image: 'https://images.unsplash.com/photo-1549924231-f129b911e442?auto=format&fit=crop&w=400&q=80' },
        { id: 4, name: 'Tesla Model 3', type: 'Electric', seats: 5, price_per_day: 150, image: 'https://images.unsplash.com/photo-1504215680853-026ed2a45def?auto=format&fit=crop&w=400&q=80' }
      ];
      for (const car of cars) {
        await pool.query(
          "INSERT INTO cars (id, name, type, seats, price_per_day, image) VALUES (?, ?, ?, ?, ?, ?)",
          [car.id, car.name, car.type, car.seats, car.price_per_day, car.image]
        );
      }
      console.log('Inserted default cars data.');
    }

    console.log('MySQL database initialized and ready.');
  } catch (err) {
    console.error('Error initializing database:', err);
    process.exit(1);
  }
}

// Helper functions
function generateToken(user) {
  const payload = { id: user.id, name: user.name, email: user.email };
  return jwt.sign(payload, SECRET_KEY, { expiresIn: '24h' });
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ error: 'Authorization header missing' });

  const token = authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Token missing in authorization' });

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
}

// Routes

// Register - POST /register
app.post('/register', async (req, res) => {
  const { name, email, password } = req.body;

  if (!name || !email || !password || password.length < 6) {
    return res.status(400).json({ error: 'Name, email and password (min 6 chars) are required' });
  }

  try {
    // Check if user exists
    const [existing] = await pool.query("SELECT id FROM users WHERE email = ?", [email.toLowerCase()]);
    if (existing.length > 0) {
      return res.status(400).json({ error: 'Email already registered' });
    }

    // Hash password
    const hash = await bcrypt.hash(password, 10);

    // Insert user
    await pool.query("INSERT INTO users (name, email, password) VALUES (?, ?, ?)", [name, email.toLowerCase(), hash]);

    res.json({ message: 'User  registered successfully' });
  } catch (err) {
    console.error('Register error:', err);
    res.status(500).json({ error: 'Database error during registration' });
  }
});

// Login - POST /login
app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  try {
    const [users] = await pool.query("SELECT * FROM users WHERE email = ?", [email.toLowerCase()]);
    if (users.length === 0) {
      return res.status(400).json({ error: 'User  not found' });
    }

    const user = users[0];
    const passMatch = await bcrypt.compare(password, user.password);
    if (!passMatch) {
      return res.status(400).json({ error: 'Incorrect password' });
    }

    const token = generateToken(user);
    res.json({ token, user: { id: user.id, name: user.name, email: user.email } });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Database error during login' });
  }
});

// Get cars list - GET /cars
app.get('/cars', async (req, res) => {
  try {
    const [cars] = await pool.query("SELECT * FROM cars");
    res.json(cars);
  } catch (err) {
    console.error('Error fetching cars:', err);
    res.status(500).json({ error: 'Database error fetching cars' });
  }
});

// Create booking - POST /bookings (authenticated)
// app.post('/bookings', authenticateToken, async (req, res) => {
//   const user_id = req.user.id;
//   const { car_id, pickup_date, dropoff_date, driver_age, total_price } = req.body;

//   // Basic validation
//   if (!car_id || !pickup_date || !dropoff_date || !driver_age || !total_price) {
//     return res.status(400).json({ error: 'All booking details required' });
//   }
//   if (driver_age < 18) {
//     return res.status(400).json({ error: 'Driver must be at least 18 years old' });
//   }
//   if (new Date(pickup_date) > new Date(dropoff_date)) {
//     return res.status(400).json({ error: 'Drop-off date must be after pick-up date' });
//   }

//   try {
//     const [result] = await pool.query(
//       "INSERT INTO bookings (user_id, car_id, pickup_date, dropoff_date, driver_age, total_price) VALUES (?, ?, ?, ?, ?, ?)",
//       [user_id, car_id, pickup_date, dropoff_date, driver_age, total_price]
//     );
//     // Return booking id to client
//     const bookingId = result.insertId;
//     res.json({ message: 'Booking created successfully', bookingId });
//   } catch (err) {
//     console.error('Error creating booking:', err);
//     res.status(500).json({ error: 'Database error while creating booking' });
//   }
// });

// // Car-specific reviews

// // Get reviews for a car - GET /cars/:carId/reviews
// app.get('/cars/:carId/reviews', async (req, res) => {
//   const carId = req.params.carId;
//   try {
//     const [reviews] = await pool.query(
//       `SELECT r.id, r.rating, r.comment, r.created_at, u.name as user_name 
//          FROM reviews r 
//          JOIN users u ON r.user_id = u.id 
//          WHERE r.car_id = ? ORDER BY r.created_at DESC`, 
//       [carId]
//     );
//     res.json(reviews);
//   } catch (err) {
//     console.error('Error fetching reviews:', err);
//     res.status(500).json({ error: 'Database error fetching reviews' });
//   }
// });

// Create booking - POST /bookings (authenticated)
app.post('/bookings', authenticateToken, async (req, res) => {
  const user_id = req.user.id;
  const { car_id, pickup_date, dropoff_date, driver_age, total_price } = req.body;

  // Basic validation
  if (!car_id || !pickup_date || !dropoff_date || !driver_age || !total_price) {
    return res.status(400).json({ error: 'All booking details required' });
  }
  if (driver_age < 18) {
    return res.status(400).json({ error: 'Driver must be at least 18 years old' });
  }
  if (new Date(pickup_date) > new Date(dropoff_date)) {
    return res.status(400).json({ error: 'Drop-off date must be after pick-up date' });
  }

  try {
    // Check if the car is available for the requested dates
    const [availability] = await pool.query(
      `SELECT COUNT(*) as count FROM bookings 
       WHERE car_id = ? 
       AND ((pickup_date <= ? AND dropoff_date >= ?) OR (pickup_date <= ? AND dropoff_date >= ?))`,
      [car_id, dropoff_date, pickup_date, pickup_date, dropoff_date]
    );

    if (availability[0].count > 0) {
      return res.status(400).json({ error: 'Car is not available for the selected dates' });
    }

    // Proceed with booking
    const [result] = await pool.query(
      "INSERT INTO bookings (user_id, car_id, pickup_date, dropoff_date, driver_age, total_price) VALUES (?, ?, ?, ?, ?, ?)",
      [user_id, car_id, pickup_date, dropoff_date, driver_age, total_price]
    );

    // Return booking id to client
    const bookingId = result.insertId;
    res.json({ message: 'Booking created successfully', bookingId });
  } catch (err) {
    console.error('Error creating booking:', err);
    res.status(500).json({ error: 'Database error while creating booking' });
  }
});


// Create a review - POST /cars/:carId/reviews (authenticated)
app.post('/cars/:carId/reviews', authenticateToken, async (req, res) => {
  const carId = req.params.carId;
  const userId = req.user.id;
  const { rating, comment } = req.body;

  if (!rating || rating < 1 || rating > 5) {
    return res.status(400).json({ error: 'Rating must be between 1 and 5' });
  }

  try {
    await pool.query(
      "INSERT INTO reviews (user_id, car_id, rating, comment) VALUES (?, ?, ?, ?)",
      [userId, carId, rating, comment || ""]
    );
    res.json({ message: 'Review submitted successfully' });
  } catch (err) {
    console.error('Error creating review:', err);
    res.status(500).json({ error: 'Database error creating review' });
  }
});

// Service-wide reviews

// Get all service reviews - GET /service-reviews
app.get('/service-reviews', async (req, res) => {
  try {
    const [reviews] = await pool.query(
      `SELECT sr.id, sr.rating, sr.comment, sr.created_at, u.name as user_name 
         FROM service_reviews sr 
         JOIN users u ON sr.user_id = u.id
         ORDER BY sr.created_at DESC`
    );
    res.json(reviews);
  } catch (err) {
    console.error('Error fetching service reviews:', err);
    res.status(500).json({ error: 'Database error fetching service reviews' });
  }
});

// Check car availability - POST /cars/:carId/availability
app.post('/cars/:carId/availability', authenticateToken, async (req, res) => {
  const carId = req.params.carId;
  const { pickup_date, dropoff_date } = req.body;

  try {
    const [availability] = await pool.query(
      `SELECT COUNT(*) as count FROM bookings 
       WHERE car_id = ? 
       AND ((pickup_date <= ? AND dropoff_date >= ?) OR (pickup_date <= ? AND dropoff_date >= ?))`,
      [carId, dropoff_date, pickup_date, pickup_date, dropoff_date]
    );

    if (availability[0].count > 0) {
      return res.status(400).json({ error: 'Car is not available for the selected dates' });
    }

    res.json({ message: 'Car is available' });
  } catch (err) {
    console.error('Error checking availability:', err);
    res.status(500).json({ error: 'Database error checking availability' });
  }
});


// Create a service review - POST /service-reviews (authenticated)
app.post('/service-reviews', authenticateToken, async (req, res) => {
  const userId = req.user.id;
  const { rating, comment } = req.body;

  if (!rating || rating < 1 || rating > 5) {
    return res.status(400).json({ error: 'Rating must be between 1 and 5' });
  }

  try {
    await pool.query(
      "INSERT INTO service_reviews (user_id, rating, comment) VALUES (?, ?, ?)",
      [userId, rating, comment || ""]
    );
    res.json({ message: 'Service review submitted successfully' });
  } catch (err) {
    console.error('Error creating service review:', err);
    res.status(500).json({ error: 'Database error creating service review' });
  }
});

// Process payment - POST /payment (authenticated)
app.post('/payment', authenticateToken, async (req, res) => {
  const { bookingId, paymentMethod, amount, status = 'completed', transactionId } = req.body;

  if (!bookingId || !amount) {
    return res.status(400).json({ error: 'Booking ID and amount are required' });
  }

  try {
    // Save payment record
    await pool.query(
      "INSERT INTO payments (booking_id, payment_method, amount, status, transaction_id) VALUES (?, ?, ?, ?, ?)",
      [bookingId, paymentMethod || 'card', amount, status, transactionId || null]
    );
    res.json({ message: 'Payment processed and recorded successfully' });
  } catch (err) {
    console.error('Error saving payment:', err);
    res.status(500).json({ error: 'Database error saving payment' });
  }
});

// Start server after DB init
initDb().then(() => {
  app.listen(PORT, () => {
    console.log(`Car Rental Backend Server running on port ${PORT}`);
  });
}).catch(err => {
  console.error('Failed to start server:', err);
});

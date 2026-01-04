// LRC Attendance System - Node.js Backend Server
// To run: 1. Save as server.js
//         2. Run: npm init -y
//         3. Run: npm install express cors jsonwebtoken bcryptjs
//         4. Run: node server.js

const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = 3000;
const JWT_SECRET = 'lrc-secret-key-2024';

// Middleware
app.use(cors({
    origin: [
        'https://lrc-public.netlify.app',  
        'https://lrc-admin.netlify.app',   
        'http://localhost:5500',
        'http://127.0.0.1:5500'
    ],
    credentials: true
}));
app.use(express.json());

// In-memory database
const db = {
    users: [],
    attendance: [],
    messages: [],
    broadcasts: []
};

// Initialize admin account
async function initializeAdmin() {
    const hashedPassword = await bcrypt.hash('admin123', 10);
    db.users.push({
        id: 1,
        name: 'Admin',
        email: 'admin@lrc.edu',
        password: hashedPassword,
        level: 'Admin',
        isAdmin: true,
        createdAt: new Date()
    });
    console.log('✅ Admin account initialized');
    console.log('📧 Email: admin@lrc.edu');
    console.log('🔑 Password: admin123');
}

initializeAdmin();

// Authentication Middleware
const authenticate = (req, res, next) => {
    const token = req.headers.authorization?.replace('Bearer ', '');
    
    if (!token) {
        return res.status(401).json({ message: 'Authentication required' });
    }
    
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.userId = decoded.userId;
        req.user = db.users.find(u => u.id === decoded.userId);
        
        if (!req.user) {
            return res.status(401).json({ message: 'User not found' });
        }
        
        next();
    } catch (error) {
        res.status(401).json({ message: 'Invalid token' });
    }
};

// Admin Middleware
const requireAdmin = (req, res, next) => {
    if (!req.user.isAdmin) {
        return res.status(403).json({ message: 'Admin access required' });
    }
    next();
};

// ==================== AUTH ROUTES ====================

// Sign Up
app.post('/api/auth/signup', async (req, res) => {
    try {
        const { name, email, level, password } = req.body;
        
        // Validation
        if (!name || !email || !level || !password) {
            return res.status(400).json({ message: 'All fields are required' });
        }
        
        // Check if user exists
        if (db.users.find(u => u.email === email)) {
            return res.status(400).json({ message: 'Email already exists' });
        }
        
        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);
        
        // Create user
        const user = {
            id: db.users.length + 1,
            name,
            email,
            level,
            password: hashedPassword,
            isAdmin: false,
            createdAt: new Date()
        };
        
        db.users.push(user);
        
        res.status(201).json({ 
            message: 'Registration successful',
            user: { id: user.id, name: user.name, email: user.email, level: user.level }
        });
    } catch (error) {
        console.error('Signup error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Login
app.post('/api/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        // Find user
        const user = db.users.find(u => u.email === email);
        
        if (!user) {
            return res.status(401).json({ message: 'Invalid credentials' });
        }
        
        // Check password
        const validPassword = await bcrypt.compare(password, user.password);
        
        if (!validPassword) {
            return res.status(401).json({ message: 'Invalid credentials' });
        }
        
        // Generate token
        const token = jwt.sign({ userId: user.id }, JWT_SECRET, { expiresIn: '7d' });
        
        res.json({
            token,
            user: {
                id: user.id,
                name: user.name,
                email: user.email,
                level: user.level,
                isAdmin: user.isAdmin
            }
        });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Get Current User
app.get('/api/auth/me', authenticate, (req, res) => {
    res.json({
        id: req.user.id,
        name: req.user.name,
        email: req.user.email,
        level: req.user.level,
        isAdmin: req.user.isAdmin
    });
});

// ==================== ATTENDANCE ROUTES ====================

// Sign In to Meeting
app.post('/api/attendance/sign-in', authenticate, (req, res) => {
    try {
        const today = new Date().toDateString();
        
        // Check if already has an attendance record today
        const existing = db.attendance.find(
            a => a.userId === req.userId && new Date(a.signInTime).toDateString() === today
        );
        
        if (existing) {
            return res.status(400).json({ message: 'Already signed in today' });
        }
        
        // Create attendance record with sign in time
        const attendance = {
            id: db.attendance.length + 1,
            userId: req.userId,
            signInTime: new Date(),
            signOutTime: null,
            status: 'In Progress',
            createdAt: new Date()
        };
        
        db.attendance.push(attendance);
        
        res.status(201).json({ 
            message: 'Signed in successfully',
            attendance 
        });
    } catch (error) {
        console.error('Sign in error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Sign Out from Meeting
app.post('/api/attendance/sign-out', authenticate, (req, res) => {
    try {
        const today = new Date().toDateString();
        
        // Find today's attendance record
        const attendance = db.attendance.find(
            a => a.userId === req.userId && 
                 new Date(a.signInTime).toDateString() === today &&
                 !a.signOutTime
        );
        
        if (!attendance) {
            return res.status(400).json({ message: 'No active sign-in found for today' });
        }
        
        // Update with sign out time
        attendance.signOutTime = new Date();
        attendance.status = 'Completed';
        
        res.json({ 
            message: 'Signed out successfully',
            attendance 
        });
    } catch (error) {
        console.error('Sign out error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Check Attendance Status
app.get('/api/attendance/status', authenticate, (req, res) => {
    try {
        const today = new Date().toDateString();
        
        const attendance = db.attendance.find(
            a => a.userId === req.userId && new Date(a.signInTime).toDateString() === today
        );
        
        if (!attendance) {
            return res.json({ 
                signedIn: false,
                signedOut: false
            });
        }
        
        res.json({ 
            signedIn: true,
            signedOut: !!attendance.signOutTime,
            signInTime: attendance.signInTime,
            signOutTime: attendance.signOutTime
        });
    } catch (error) {
        console.error('Check status error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Get My Attendance
app.get('/api/attendance/my', authenticate, (req, res) => {
    try {
        const myAttendance = db.attendance
            .filter(a => a.userId === req.userId)
            .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
        
        res.json(myAttendance);
    } catch (error) {
        console.error('Get attendance error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Get All Attendance (Admin)
app.get('/api/attendance/all', authenticate, requireAdmin, (req, res) => {
    try {
        const attendance = db.attendance
            .map(a => ({
                ...a,
                user: {
                    name: db.users.find(u => u.id === a.userId)?.name,
                    level: db.users.find(u => u.id === a.userId)?.level
                },
                duration: a.signOutTime ? 
                    Math.floor((new Date(a.signOutTime) - new Date(a.signInTime)) / (1000 * 60)) : 
                    null
            }))
            .sort((a, b) => new Date(b.signInTime) - new Date(a.signInTime));
        
        res.json(attendance);
    } catch (error) {
        console.error('Get all attendance error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// ==================== MESSAGE ROUTES ====================

// Send Message to Admin
app.post('/api/messages/send', authenticate, (req, res) => {
    try {
        const { text } = req.body;
        
        if (!text) {
            return res.status(400).json({ message: 'Message text is required' });
        }
        
        const message = {
            id: db.messages.length + 1,
            userId: req.userId,
            text,
            createdAt: new Date()
        };
        
        db.messages.push(message);
        
        res.status(201).json({ 
            message: 'Message sent successfully',
            data: message 
        });
    } catch (error) {
        console.error('Send message error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Get All Messages (Admin)
app.get('/api/messages/all', authenticate, requireAdmin, (req, res) => {
    try {
        const messages = db.messages
            .map(m => ({
                ...m,
                user: {
                    name: db.users.find(u => u.id === m.userId)?.name,
                    email: db.users.find(u => u.id === m.userId)?.email
                }
            }))
            .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
        
        res.json(messages);
    } catch (error) {
        console.error('Get messages error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Broadcast Message (Admin)
app.post('/api/messages/broadcast', authenticate, requireAdmin, (req, res) => {
    try {
        const { text } = req.body;
        
        if (!text) {
            return res.status(400).json({ message: 'Message text is required' });
        }
        
        const broadcast = {
            id: db.broadcasts.length + 1,
            text,
            createdAt: new Date()
        };
        
        db.broadcasts.push(broadcast);
        
        res.status(201).json({ 
            message: 'Broadcast sent successfully',
            data: broadcast 
        });
    } catch (error) {
        console.error('Broadcast error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Get Broadcasts
app.get('/api/messages/broadcasts', authenticate, (req, res) => {
    try {
        const broadcasts = db.broadcasts
            .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
        
        res.json(broadcasts);
    } catch (error) {
        console.error('Get broadcasts error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// ==================== ADMIN ROUTES ====================

// Get Stats
app.get('/api/admin/stats', authenticate, requireAdmin, (req, res) => {
    try {
        const today = new Date().toDateString();
        
        const stats = {
            totalMembers: db.users.filter(u => !u.isAdmin).length,
            presentToday: db.attendance.filter(
                a => new Date(a.signInTime).toDateString() === today
            ).length,
            totalMessages: db.messages.length,
            currentlyInMeeting: db.attendance.filter(
                a => new Date(a.signInTime).toDateString() === today && !a.signOutTime
            ).length
        };
        
        res.json(stats);
    } catch (error) {
        console.error('Get stats error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// Get All Members
app.get('/api/admin/members', authenticate, requireAdmin, (req, res) => {
    try {
        const members = db.users
            .filter(u => !u.isAdmin)
            .map(u => ({
                id: u.id,
                name: u.name,
                email: u.email,
                level: u.level,
                createdAt: u.createdAt
            }))
            .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
        
        res.json(members);
    } catch (error) {
        console.error('Get members error:', error);
        res.status(500).json({ message: 'Server error' });
    }
});

// ==================== START SERVER ====================

app.listen(PORT, () => {
    console.log('');
    console.log('╔══════════════════════════════════════════════════╗');
    console.log('║   🎓 LRC Attendance System - Backend Server     ║');
    console.log('╚══════════════════════════════════════════════════╝');
    console.log('');
    console.log(`🚀 Server running on: http://localhost:${PORT}`);
    console.log(`📡 API endpoint: http://localhost:${PORT}/api`);
    console.log('');
    console.log('═══════════════ ADMIN CREDENTIALS ════════════════');
    console.log('  📧 Email: admin@lrc.edu');
    console.log('  🔑 Password: admin123');
    console.log('══════════════════════════════════════════════════');
    console.log('');
    console.log('✅ Ready to accept connections!');
    console.log('');
});
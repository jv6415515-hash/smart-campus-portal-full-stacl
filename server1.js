const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const Joi = require('joi');
require('dotenv').config();

const app = express();

// Security Middleware
app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:3000',
  credentials: true
}));
app.use(express.json({ limit: '10mb' }));

// Rate Limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per windowMs
  message: 'Too many requests from this IP, please try again later.'
});
app.use('/api/', limiter);

// MongoDB Connection
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/smartcampus';

mongoose.connect(MONGODB_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log('✅ Connected to MongoDB'))
.catch(err => console.error('❌ MongoDB connection error:', err));

// Environment Variables Validation
const requiredEnvVars = ['JWT_SECRET'];
requiredEnvVars.forEach(envVar => {
  if (!process.env[envVar]) {
    console.error(`❌ Missing required environment variable: ${envVar}`);
    process.exit(1);
  }
});

// Validation Schemas
const registerSchema = Joi.object({
  firstName: Joi.string().min(2).max(50).required(),
  lastName: Joi.string().min(2).max(50).required(),
  username: Joi.string().alphanum().min(3).max(30).required(),
  password: Joi.string().min(6).required(),
  email: Joi.string().email().required(),
  phone: Joi.string().pattern(/^\+?[\d\s-()]{10,}$/).required()
});

const loginSchema = Joi.object({
  username: Joi.string().required(),
  password: Joi.string().required()
});

// Database Schemas
const userSchema = new mongoose.Schema({
  firstName: { type: String, required: true },
  lastName: { type: String, required: true },
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  phone: { type: String, required: true },
  rollNo: { type: String, required: true, unique: true },
  department: { type: String, default: 'Computer Science & Engineering' },
  batch: { type: String, default: '2021-2025' },
  role: { type: String, enum: ['student', 'faculty', 'admin'], default: 'student' },
  createdAt: { type: Date, default: Date.now }
});

const courseSchema = new mongoose.Schema({
  courseCode: { type: String, required: true, unique: true },
  courseName: { type: String, required: true },
  faculty: { type: String, required: true },
  credits: { type: Number, required: true, min: 1, max: 5 },
  semester: { type: Number, required: true, min: 1, max: 8 },
  description: { type: String }
});

const gradeSchema = new mongoose.Schema({
  studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  courseCode: { type: String, required: true },
  internal: { type: Number, required: true, min: 0, max: 40 },
  external: { type: Number, required: true, min: 0, max: 60 },
  total: { type: Number, required: true, min: 0, max: 100 },
  grade: { type: String, required: true, enum: ['A', 'B+', 'B', 'C+', 'C', 'D', 'F'] },
  points: { type: Number, required: true, min: 0, max: 10 },
  semester: { type: Number, required: true, min: 1, max: 8 }
});

const attendanceSchema = new mongoose.Schema({
  studentId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  courseCode: { type: String, required: true },
  classesHeld: { type: Number, required: true, min: 0 },
  classesAttended: { type: Number, required: true, min: 0 },
  attendancePercentage: { type: Number, required: true, min: 0, max: 100 },
  semester: { type: Number, required: true, min: 1, max: 8 }
});

const eventSchema = new mongoose.Schema({
  eventName: { type: String, required: true },
  eventDate: { type: Date, required: true },
  venue: { type: String, required: true },
  time: { type: String, required: true },
  description: { type: String, required: true },
  organizer: { type: String, required: true },
  maxParticipants: { type: Number, default: 100 },
  registeredStudents: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  createdAt: { type: Date, default: Date.now }
});

const assignmentSchema = new mongoose.Schema({
  courseCode: { type: String, required: true },
  assignmentName: { type: String, required: true },
  dueDate: { type: Date, required: true },
  description: { type: String, required: true },
  maxMarks: { type: Number, default: 100 },
  status: { type: String, enum: ['pending', 'submitted', 'overdue', 'graded'], default: 'pending' },
  submittedBy: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  submissionDate: { type: Date },
  fileUrl: { type: String },
  marksObtained: { type: Number, min: 0 },
  feedback: { type: String }
});

// Create indexes for better performance
userSchema.index({ email: 1 }, { unique: true });
userSchema.index({ username: 1 }, { unique: true });
userSchema.index({ rollNo: 1 }, { unique: true });
gradeSchema.index({ studentId: 1, courseCode: 1 }, { unique: true });
attendanceSchema.index({ studentId: 1, courseCode: 1 }, { unique: true });
courseSchema.index({ courseCode: 1 }, { unique: true });

const User = mongoose.model('User', userSchema);
const Course = mongoose.model('Course', courseSchema);
const Grade = mongoose.model('Grade', gradeSchema);
const Attendance = mongoose.model('Attendance', attendanceSchema);
const Event = mongoose.model('Event', eventSchema);
const Assignment = mongoose.model('Assignment', assignmentSchema);

const JWT_SECRET = process.env.JWT_SECRET;

// Response Wrapper Middleware
const apiResponse = (req, res, next) => {
  res.apiSuccess = (data, message = 'Success', statusCode = 200) => {
    res.status(statusCode).json({
      success: true,
      message,
      data,
      timestamp: new Date().toISOString()
    });
  };
  
  res.apiError = (message = 'Error', statusCode = 500, errors = null) => {
    res.status(statusCode).json({
      success: false,
      message,
      errors,
      timestamp: new Date().toISOString()
    });
  };
  next();
};
app.use(apiResponse);

// Authentication Middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.apiError('Access token required', 401);
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.apiError('Invalid or expired token', 403);
    }
    req.user = user;
    next();
  });
};

// Routes

// User Registration
app.post('/api/register', async (req, res) => {
  try {
    // Validate request body
    const { error, value } = registerSchema.validate(req.body);
    if (error) {
      return res.apiError(error.details[0].message, 400);
    }

    const { firstName, lastName, username, password, email, phone } = value;

    // Check if user already exists
    const existingUser = await User.findOne({ 
      $or: [{ email }, { username }] 
    });

    if (existingUser) {
      return res.apiError('User with this email or username already exists', 400);
    }

    // Generate roll number
    const rollNo = 'CS' + Date.now().toString().slice(-6);

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 12);

    // Create new user
    const newUser = new User({
      firstName,
      lastName,
      username,
      password: hashedPassword,
      email,
      phone,
      rollNo
    });

    await newUser.save();

    // Generate JWT token
    const token = jwt.sign(
      { 
        userId: newUser._id, 
        username: newUser.username,
        role: newUser.role 
      },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.apiSuccess({
      token,
      user: {
        id: newUser._id,
        firstName: newUser.firstName,
        lastName: newUser.lastName,
        username: newUser.username,
        email: newUser.email,
        rollNo: newUser.rollNo,
        department: newUser.department,
        batch: newUser.batch,
        role: newUser.role
      }
    }, 'User registered successfully', 201);
  } catch (error) {
    console.error('Registration error:', error);
    res.apiError('Server error during registration', 500);
  }
});

// User Login
app.post('/api/login', async (req, res) => {
  try {
    // Validate request body
    const { error, value } = loginSchema.validate(req.body);
    if (error) {
      return res.apiError(error.details[0].message, 400);
    }

    const { username, password } = value;

    // Find user
    const user = await User.findOne({ username });
    if (!user) {
      return res.apiError('Invalid credentials', 400);
    }

    // Check password
    const isPasswordValid = await bcrypt.compare(password, user.password);
    if (!isPasswordValid) {
      return res.apiError('Invalid credentials', 400);
    }

    // Generate JWT token
    const token = jwt.sign(
      { 
        userId: user._id, 
        username: user.username,
        role: user.role 
      },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.apiSuccess({
      token,
      user: {
        id: user._id,
        firstName: user.firstName,
        lastName: user.lastName,
        username: user.username,
        email: user.email,
        rollNo: user.rollNo,
        department: user.department,
        batch: user.batch,
        role: user.role
      }
    }, 'Login successful');
  } catch (error) {
    console.error('Login error:', error);
    res.apiError('Server error during login', 500);
  }
});

// Get User Profile
app.get('/api/profile', authenticateToken, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId).select('-password');
    if (!user) {
      return res.apiError('User not found', 404);
    }
    res.apiSuccess(user);
  } catch (error) {
    console.error('Profile error:', error);
    res.apiError('Server error', 500);
  }
});

// Update User Profile
app.put('/api/profile', authenticateToken, async (req, res) => {
  try {
    const { firstName, lastName, phone } = req.body;
    
    const user = await User.findByIdAndUpdate(
      req.user.userId,
      { firstName, lastName, phone },
      { new: true, runValidators: true }
    ).select('-password');

    if (!user) {
      return res.apiError('User not found', 404);
    }

    res.apiSuccess(user, 'Profile updated successfully');
  } catch (error) {
    console.error('Profile update error:', error);
    res.apiError('Server error', 500);
  }
});

// Get Courses
app.get('/api/courses', authenticateToken, async (req, res) => {
  try {
    const { semester } = req.query;
    const filter = semester ? { semester: parseInt(semester) } : {};
    
    const courses = await Course.find(filter).sort({ courseCode: 1 });
    res.apiSuccess(courses);
  } catch (error) {
    console.error('Courses error:', error);
    res.apiError('Server error', 500);
  }
});

// Get Grades
app.get('/api/grades', authenticateToken, async (req, res) => {
  try {
    const { semester } = req.query;
    const filter = { studentId: req.user.userId };
    
    if (semester) {
      filter.semester = parseInt(semester);
    }
    
    const grades = await Grade.find(filter).populate('studentId', 'firstName lastName rollNo');
    
    // Calculate GPA
    const semesterGrades = grades.filter(grade => grade.semester === parseInt(semester) || !semester);
    const totalPoints = semesterGrades.reduce((sum, grade) => sum + grade.points, 0);
    const gpa = semesterGrades.length > 0 ? (totalPoints / semesterGrades.length).toFixed(2) : 0;
    
    res.apiSuccess({ grades, gpa: parseFloat(gpa) });
  } catch (error) {
    console.error('Grades error:', error);
    res.apiError('Server error', 500);
  }
});

// Get Attendance
app.get('/api/attendance', authenticateToken, async (req, res) => {
  try {
    const { semester } = req.query;
    const filter = { studentId: req.user.userId };
    
    if (semester) {
      filter.semester = parseInt(semester);
    }
    
    const attendance = await Attendance.find(filter).populate('studentId', 'firstName lastName rollNo');
    
    // Calculate overall attendance
    const overallAttendance = attendance.reduce((acc, record) => {
      acc.totalHeld += record.classesHeld;
      acc.totalAttended += record.classesAttended;
      return acc;
    }, { totalHeld: 0, totalAttended: 0 });
    
    const overallPercentage = overallAttendance.totalHeld > 0 
      ? ((overallAttendance.totalAttended / overallAttendance.totalHeld) * 100).toFixed(2)
      : 0;
    
    res.apiSuccess({ 
      attendance, 
      overall: {
        totalHeld: overallAttendance.totalHeld,
        totalAttended: overallAttendance.totalAttended,
        percentage: parseFloat(overallPercentage)
      }
    });
  } catch (error) {
    console.error('Attendance error:', error);
    res.apiError('Server error', 500);
  }
});

// Get Events
app.get('/api/events', authenticateToken, async (req, res) => {
  try {
    const { upcoming } = req.query;
    const filter = upcoming === 'true' ? { eventDate: { $gte: new Date() } } : {};
    
    const events = await Event.find(filter)
      .populate('registeredStudents', 'firstName lastName rollNo')
      .sort({ eventDate: 1 });
    
    res.apiSuccess(events);
  } catch (error) {
    console.error('Events error:', error);
    res.apiError('Server error', 500);
  }
});

// Register for Event
app.post('/api/events/:eventId/register', authenticateToken, async (req, res) => {
  try {
    const event = await Event.findById(req.params.eventId);
    if (!event) {
      return res.apiError('Event not found', 404);
    }

    // Check if event is in the past
    if (new Date(event.eventDate) < new Date()) {
      return res.apiError('Cannot register for past events', 400);
    }

    // Check if already registered
    if (event.registeredStudents.includes(req.user.userId)) {
      return res.apiError('Already registered for this event', 400);
    }

    // Check if event is full
    if (event.registeredStudents.length >= event.maxParticipants) {
      return res.apiError('Event is full', 400);
    }

    event.registeredStudents.push(req.user.userId);
    await event.save();

    const updatedEvent = await Event.findById(req.params.eventId)
      .populate('registeredStudents', 'firstName lastName rollNo');

    res.apiSuccess(updatedEvent, 'Successfully registered for event');
  } catch (error) {
    console.error('Event registration error:', error);
    res.apiError('Server error', 500);
  }
});

// Get Assignments
app.get('/api/assignments', authenticateToken, async (req, res) => {
  try {
    const { courseCode, status } = req.query;
    const filter = {};
    
    if (courseCode) filter.courseCode = courseCode;
    if (status) filter.status = status;
    
    const assignments = await Assignment.find(filter)
      .populate('submittedBy', 'firstName lastName rollNo')
      .sort({ dueDate: 1 });
    
    res.apiSuccess(assignments);
  } catch (error) {
    console.error('Assignments error:', error);
    res.apiError('Server error', 500);
  }
});

// Submit Assignment
app.post('/api/assignments/:assignmentId/submit', authenticateToken, async (req, res) => {
  try {
    const { fileUrl } = req.body;
    const assignment = await Assignment.findById(req.params.assignmentId);

    if (!assignment) {
      return res.apiError('Assignment not found', 404);
    }

    // Check if due date has passed
    if (new Date() > assignment.dueDate) {
      assignment.status = 'overdue';
    } else {
      assignment.status = 'submitted';
    }

    assignment.submittedBy = req.user.userId;
    assignment.submissionDate = new Date();
    assignment.fileUrl = fileUrl;

    await assignment.save();

    const updatedAssignment = await Assignment.findById(req.params.assignmentId)
      .populate('submittedBy', 'firstName lastName rollNo');

    res.apiSuccess(updatedAssignment, 'Assignment submitted successfully');
  } catch (error) {
    console.error('Assignment submission error:', error);
    res.apiError('Server error', 500);
  }
});

// Get Dashboard Stats
app.get('/api/dashboard', authenticateToken, async (req, res) => {
  try {
    const userId = req.user.userId;
    
    const [grades, attendance, upcomingEvents, pendingAssignments] = await Promise.all([
      Grade.find({ studentId: userId }),
      Attendance.find({ studentId: userId }),
      Event.find({ eventDate: { $gte: new Date() } }).sort({ eventDate: 1 }).limit(3),
      Assignment.find({ status: 'pending', dueDate: { $gte: new Date() } }).sort({ dueDate: 1 }).limit(5)
    ]);

    // Calculate overall GPA
    const overallGPA = grades.length > 0 
      ? (grades.reduce((sum, grade) => sum + grade.points, 0) / grades.length).toFixed(2)
      : 0;

    // Calculate overall attendance
    const overallAttendance = attendance.reduce((acc, record) => {
      acc.totalHeld += record.classesHeld;
      acc.totalAttended += record.classesAttended;
      return acc;
    }, { totalHeld: 0, totalAttended: 0 });

    const overallPercentage = overallAttendance.totalHeld > 0 
      ? ((overallAttendance.totalAttended / overallAttendance.totalHeld) * 100).toFixed(2)
      : 0;

    res.apiSuccess({
      stats: {
        gpa: parseFloat(overallGPA),
        attendance: parseFloat(overallPercentage),
        courses: await Course.countDocuments(),
        assignments: pendingAssignments.length
      },
      upcomingEvents,
      pendingAssignments
    });
  } catch (error) {
    console.error('Dashboard error:', error);
    res.apiError('Server error', 500);
  }
});

// Health check
app.get('/api/health', (req, res) => {
  res.apiSuccess({ 
    status: 'Server is running', 
    timestamp: new Date().toISOString(),
    database: mongoose.connection.readyState === 1 ? 'Connected' : 'Disconnected',
    uptime: process.uptime()
  });
});

// Seed sample data endpoint (protected in production)
app.post('/api/seed-data', async (req, res) => {
  try {
    // In production, protect this endpoint
    if (process.env.NODE_ENV === 'production' && req.headers['x-secret-key'] !== process.env.SEED_SECRET) {
      return res.apiError('Unauthorized', 401);
    }

    // Clear existing data
    await Promise.all([
      User.deleteMany({}),
      Course.deleteMany({}),
      Grade.deleteMany({}),
      Attendance.deleteMany({}),
      Event.deleteMany({}),
      Assignment.deleteMany({})
    ]);

    // Create sample user
    const hashedPassword = await bcrypt.hash('password123', 12);
    const user = await User.create({
      firstName: 'Jeevitha',
      lastName: 'Student',
      username: 'jeevitha2021',
      password: hashedPassword,
      email: 'jeevitha@campus.edu',
      phone: '+919876543210',
      rollNo: 'CS2021054',
      department: 'Computer Science & Engineering',
      batch: '2021-2025'
    });

    // Create sample courses
    const courses = await Course.create([
      {
        courseCode: 'CS401',
        courseName: 'Web Technology',
        faculty: 'Dr. Smith',
        credits: 3,
        semester: 5,
        description: 'Advanced web development technologies and frameworks'
      },
      {
        courseCode: 'CS402',
        courseName: 'Data Structures',
        faculty: 'Dr. Johnson',
        credits: 4,
        semester: 5,
        description: 'Fundamental data structures and algorithms'
      },
      {
        courseCode: 'CS403',
        courseName: 'Database Systems',
        faculty: 'Dr. Williams',
        credits: 4,
        semester: 5,
        description: 'Database design, implementation and management'
      }
    ]);

    // Create sample grades
    await Grade.create([
      {
        studentId: user._id,
        courseCode: 'CS401',
        internal: 38,
        external: 52,
        total: 90,
        grade: 'A',
        points: 9,
        semester: 5
      },
      {
        studentId: user._id,
        courseCode: 'CS402',
        internal: 35,
        external: 48,
        total: 83,
        grade: 'B+',
        points: 8,
        semester: 5
      },
      {
        studentId: user._id,
        courseCode: 'CS403',
        internal: 32,
        external: 45,
        total: 77,
        grade: 'B',
        points: 7,
        semester: 5
      }
    ]);

    // Create sample attendance
    await Attendance.create([
      {
        studentId: user._id,
        courseCode: 'CS401',
        classesHeld: 30,
        classesAttended: 28,
        attendancePercentage: 93,
        semester: 5
      },
      {
        studentId: user._id,
        courseCode: 'CS402',
        classesHeld: 32,
        classesAttended: 27,
        attendancePercentage: 84,
        semester: 5
      },
      {
        studentId: user._id,
        courseCode: 'CS403',
        classesHeld: 28,
        classesAttended: 25,
        attendancePercentage: 89,
        semester: 5
      }
    ]);

    // Create sample events
    await Event.create([
      {
        eventName: 'Tech Symposium 2023',
        eventDate: new Date('2023-12-15'),
        venue: 'Innovation Center',
        time: '9:00 AM - 5:00 PM',
        description: 'Annual technology conference featuring guest speakers, workshops, and project exhibitions.',
        organizer: 'Computer Science Department',
        maxParticipants: 200,
        registeredStudents: [user._id]
      },
      {
        eventName: 'Career Fair 2024',
        eventDate: new Date('2024-01-10'),
        venue: 'Student Center',
        time: '10:00 AM - 4:00 PM',
        description: 'Connect with top companies for internships and full-time positions.',
        organizer: 'Placement Cell',
        maxParticipants: 300,
        registeredStudents: []
      }
    ]);

    // Create sample assignments
    await Assignment.create([
      {
        courseCode: 'CS401',
        assignmentName: 'Web Technology - Assignment 1',
        dueDate: new Date('2023-11-20'),
        description: 'Create a responsive website using HTML, CSS, and JavaScript',
        maxMarks: 100,
        status: 'pending'
      },
      {
        courseCode: 'CS402',
        assignmentName: 'Data Structures - Project',
        dueDate: new Date('2023-11-25'),
        description: 'Implement and analyze sorting algorithms',
        maxMarks: 100,
        status: 'submitted',
        submittedBy: user._id,
        submissionDate: new Date('2023-11-22'),
        fileUrl: 'https://example.com/assignments/ds-project.pdf',
        marksObtained: 85,
        feedback: 'Good implementation with proper documentation'
      }
    ]);

    res.apiSuccess({ 
      message: 'Sample data seeded successfully!',
      testUser: {
        username: 'jeevitha2021',
        password: 'password123'
      }
    });
  } catch (error) {
    console.error('Seed data error:', error);
    res.apiError('Error seeding data', 500);
  }
});
app.get('/', (req, res) => {
  res.json({ 
    success: true, 
    message: 'Smart Campus Portal Backend is running!',
    availableEndpoints: [
      '/api',
      '/api/students',
      '/api/courses'
    ],
    timestamp: new Date().toISOString()
  });
});


// 404 Handler
app.use('*', (req, res) => {
  res.apiError('Route not found', 404);
});

// Global Error Handler
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.apiError('Internal server error', 500);
});

const PORT = process.env.PORT || 5002;
app.listen(PORT, () => {
    console.log(`🚀 Server running on port ${PORT}`);
    console.log(`📊 MongoDB URI: ${MONGODB_URI}`);
    console.log(`🌐 API Base URL: http://localhost:${PORT}/api`);
    console.log(`🔒 Environment: ${process.env.NODE_ENV || 'development'}`);
});
// Add these routes - look for where your other app.get() routes are
// Root route - for localhost:5001

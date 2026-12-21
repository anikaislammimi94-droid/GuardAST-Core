#!/bin/bash
pkill -9 my_tool 2>/dev/null || true

echo "========================================================"
echo "  GUARDAST-CORE // STARTING SECURE CYBER ENGINE"
echo "========================================================"

# ব্যাকগ্রাউন্ডে Active Defense মোডসহ C++ ইঞ্জিন চালু করে লগ থেকে টোকেন বের করা
./build/my_tool . --defend > build/server.log 2>&1 &
sleep 1

# টার্মিনালে পরিষ্কারভাবে Secret Token দেখানো
grep "Secret Token" build/server.log
echo "Local URL : http://127.0.0.1:8080"
echo "--------------------------------------------------------"
echo "Starting Public HTTPS Tunnel (Press Ctrl+C to stop)..."

# পাবলিক HTTPS টানেল চালু করা
ssh -p 443 -o StrictHostKeyChecking=no -R0:127.0.0.1:8080 a.pinggy.io

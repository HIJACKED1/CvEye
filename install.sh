#!/bin/bash

pip3 install -r requirements.txt --break-system-packages
sudo mv CvEye.py /usr/local/bin/CvEye
sudo chmod +x /usr/local/bin/CvEye
sudo rm -rf ../CvEye

echo "Please Restart Your Terminal!!!"
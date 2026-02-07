# this command produces verbose hex + ascii dump

FILE_NAME = 

tshark -r $FILE_NAME -Y "wlan.fc.type==0" -x > ./Wifi_fuzz_ie/test_file.txt

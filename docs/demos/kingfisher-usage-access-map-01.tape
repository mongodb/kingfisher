# Run through make_demos.sh with the bundled synthetic report.
Output investigation.gif
Set Shell "bash"
Set Width 1240
Set Height 800
Set FontSize 23
Set FontFamily "Menlo"
Set LineHeight 1.29
Set Margin 36
Set MarginFill "#001e2b"
Set Padding 30
Set BorderRadius 16
Set Theme {"background":"#102733","foreground":"#e4f1f5","cursor":"#00ed64","brightGreen":"#00ed64","green":"#58ef9d","yellow":"#ffce70","cyan":"#77ddf1"}
Set WindowBar Colorful
Set WindowBarSize 48
Set Framerate 15
Set TypingSpeed 55ms

Hide
Type@1ms "export PS1='\[\e[1;92m\]❯\[\e[0m\] ' GIT_PAGER=cat"
Enter
Ctrl+L
Type@1ms "kingfisher --version"
Enter
Sleep 400ms
Show
Sleep 800ms
Type "kingfisher view docs/viewer/investigation-demo.json"
Sleep 1250ms

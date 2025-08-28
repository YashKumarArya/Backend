import { StyleSheet, Text, View, Dimensions } from "react-native";
import {Image} from 'expo-image'
import { Link } from "expo-router";
export default function Index() {
  const { width, height } = Dimensions.get("window"); // Get device screen size
  return (
    <View
      style={styles.container}
    >
<Link href="./(auth)/signup">SignUp</Link>
<Link href="./(auth)">Login</Link>


    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    // backgroundColor: "#fff",
    alignItems: "center",
    justifyContent: "center",
  },
  title: {
    fontSize: 20,
    fontWeight: "bold",
  },
  image:{
    height:10,
    width:10,
  }
});